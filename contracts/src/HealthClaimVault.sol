// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    AccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/AccessControlDefaultAdminRules.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

/**
 * @title HealthClaimVault
 * @notice Decentralized health insurance claim adjudication and payout vault supporting
 *         patient co-pays, cashless direct-to-hospital payouts, high-value auditor holds,
 *         per-hospital daily spending caps, and atomic batch claims.
 * @dev Flow: insurer funds vault and sets policies -> approved hospital signs an EIP-712
 *      ClaimBill off-chain -> patient or hospital submits it -> small claims pay instantly,
 *      large claims are queued (coverage + liquidity reserved) for insurer/auditor review.
 */
contract HealthClaimVault is AccessControlDefaultAdminRules, EIP712, ReentrancyGuard, Pausable {
    using SafeERC20 for IERC20;

    // -------------------------------------------------------------------------
    // Constants & Roles
    // -------------------------------------------------------------------------

    /// @notice Basis points denominator (10,000 bps = 100%).
    uint16 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Maximum number of bills allowed in a single `submitBatchClaims` call.
    uint256 public constant MAX_BATCH_SIZE = 10;

    /// @notice Lower bound for the configurable pending-claim expiry.
    uint64 public constant MIN_PENDING_EXPIRY = 1 hours;

    /// @notice Upper bound for the configurable pending-claim expiry.
    uint64 public constant MAX_PENDING_EXPIRY = 7 days;

    /// @notice Time after which an unreviewed pending claim can be cancelled by anyone.
    uint64 public immutable PENDING_EXPIRY;

    /// @notice Sentinel value indicating a hospital has no daily spending cap.
    uint256 public constant UNLIMITED_DAILY_CAP = 0;

    /// @notice Role for the insurance operator managing funds, policies, hospitals and limits.
    bytes32 public constant INSURER_ROLE = keccak256("INSURER_ROLE");

    /// @notice Role for approved hospitals authorized to sign off-chain medical bills.
    bytes32 public constant HOSPITAL_ROLE = keccak256("HOSPITAL_ROLE");

    /// @notice Role for auditors authorized to approve or reject queued high-value claims.
    bytes32 public constant AUDITOR_ROLE = keccak256("AUDITOR_ROLE");

    /// @notice EIP-712 typehash matching the exact field order and types of `ClaimBill`.
    bytes32 public constant CLAIMBILL_TYPEHASH = keccak256(
        "ClaimBill(address patient,address hospital,uint256 amount,bytes32 billId,uint256 deadline,bool payHospital)"
    );

    // -------------------------------------------------------------------------
    // Data Structures
    // -------------------------------------------------------------------------

    /**
     * @notice A patient's health insurance policy terms.
     * @dev `claimedAmount` and `reservedAmount` track the INSURER's share only.
     * @param maxCoverage Maximum cumulative USDC the insurer will pay for this patient.
     * @param claimedAmount Insurer-paid USDC already disbursed.
     * @param reservedAmount Insurer USDC held for this patient's pending claims.
     * @param expiresAt Unix timestamp after which new claims cannot be submitted.
     * @param copayBps Patient co-pay in basis points (0 to 10,000).
     * @param active True if the policy is active.
     */
    struct Policy {
        uint256 maxCoverage;
        uint256 claimedAmount;
        uint256 reservedAmount;
        uint64 expiresAt;
        uint16 copayBps;
        bool active;
    }

    /**
     * @notice An off-chain medical bill signed by an approved hospital.
     * @param patient Insured patient.
     * @param hospital Hospital that issued and signed the bill.
     * @param amount Gross bill amount in USDC (6 decimals) before the co-pay split.
     * @param billId Unique invoice identifier (use a hash/opaque id, never medical details).
     * @param deadline Unix timestamp after which the signature expires.
     * @param payHospital True = cashless payout to `hospital`; false = reimburse `patient`.
     */
    struct ClaimBill {
        address patient;
        address hospital;
        uint256 amount;
        bytes32 billId;
        uint256 deadline;
        bool payHospital;
    }

    /// @notice Lifecycle states of a queued high-value claim.
    enum Status {
        None,
        Pending,
        Approved,
        Rejected,
        Cancelled
    }

    /**
     * @notice State of a claim held above `autoApproveLimit` awaiting review.
     * @param patient Patient whose coverage is reserved.
     * @param payee Final recipient of the payout.
     * @param hospital Hospital that signed the bill.
     * @param billId Invoice identifier.
     * @param insurerShare Net USDC owed by the insurer after co-pay.
     * @param submittedAt Timestamp when the claim was queued.
     * @param status Current lifecycle status.
     */
    struct PendingClaim {
        address patient;
        address payee;
        address hospital;
        bytes32 billId;
        uint256 insurerShare;
        uint64 submittedAt;
        Status status;
    }

    // -------------------------------------------------------------------------
    // State Variables
    // -------------------------------------------------------------------------

    /// @notice The ERC-20 stablecoin used to fund and pay claims.
    IERC20 public immutable USDC;

    /// @notice Maximum `insurerShare` eligible for instant payout.
    uint256 public autoApproveLimit;

    /// @notice Sum of `insurerShare` across all currently Pending claims.
    uint256 public totalPendingLiability;

    /// @notice Patient address => policy.
    mapping(address => Policy) public policies;

    /// @notice keccak256(hospital, billId) => already claimed or queued (paid, pending, rejected, cancelled).
    mapping(bytes32 => bool) public claimedBillNullifiers;

    /// @notice EIP-712 digest => queued claim.
    mapping(bytes32 => PendingClaim) public pendingClaims;

    /// @notice Max daily insurer payout per hospital (0 = unlimited).
    mapping(address => uint256) public hospitalDailyCap;

    /// @notice Insurer share consumed per hospital per UTC day (`block.timestamp / 1 days`).
    mapping(address => mapping(uint256 => uint256)) public hospitalSpentPerDay;

    // -------------------------------------------------------------------------
    // Custom Errors
    // -------------------------------------------------------------------------

    /// @notice A required address parameter is the zero address.
    error ZeroAddress();
    /// @notice An amount, coverage limit, or calculated insurer share is zero.
    error ZeroAmount();
    /// @notice Policy expiry is not in the future.
    error InvalidPolicyExpiry();
    /// @notice `copayBps` exceeds 10,000.
    error InvalidCopay();
    /// @notice New `maxCoverage` is below `claimedAmount + reservedAmount`.
    error MaxCoverageBelowClaimed();
    /// @notice Caller is neither `bill.patient` nor `bill.hospital`.
    error NotAuthorizedSubmitter();
    /// @notice `block.timestamp` is past `bill.deadline`.
    error BillExpired();
    /// @notice This (hospital, billId) pair was already submitted.
    error BillAlreadyClaimed();
    /// @notice Recovered signer does not match `bill.hospital`.
    error InvalidHospitalSignature();
    /// @notice `bill.hospital` does not currently hold HOSPITAL_ROLE.
    error HospitalNotApproved();
    /// @notice The patient's policy is not active.
    error PolicyInactive();
    /// @notice `block.timestamp` is past `policy.expiresAt`.
    error PolicyExpired();
    /// @notice claimed + reserved + insurerShare would exceed `maxCoverage`.
    error CoverageExceeded();
    /// @notice The claim would exceed the hospital's daily payout cap.
    error HospitalDailyCapExceeded();
    /// @notice Vault USDC is insufficient, or a withdrawal would dip into pending reserves.
    error InsufficientVaultBalance();
    /// @notice Batch has more than `MAX_BATCH_SIZE` bills.
    error BatchTooLarge();
    /// @notice `bills.length != signatures.length`.
    error LengthMismatch();
    /// @notice Batch is empty.
    error EmptyBatch();
    /// @notice Batch contains bills for different patients.
    error MixedPatients();
    /// @notice Claim is not in `Status.Pending`.
    error NotPending();
    /// @notice Pending claim has not yet reached `PENDING_EXPIRY`.
    error PendingNotExpired();
    /// @notice Caller lacks INSURER_ROLE or AUDITOR_ROLE.
    error NotAuthorizedReviewer();
    /// @notice HOSPITAL_ROLE must be managed via approveHospital/revokeHospital.
    error HospitalRoleManagedByVault();
    /// @notice `pendingExpiry` is outside [MIN_PENDING_EXPIRY, MAX_PENDING_EXPIRY].
    error InvalidPendingExpiry();

    // -------------------------------------------------------------------------
    // Events
    // -------------------------------------------------------------------------

    /// @notice Insurer deposited USDC.
    event VaultFunded(address indexed insurer, uint256 amount);
    /// @notice Insurer withdrew unreserved USDC.
    event VaultWithdrawn(address indexed insurer, address indexed to, uint256 amount);
    /// @notice Hospital approved with a daily cap.
    event HospitalApproved(address indexed hospital, uint256 dailyCap);
    /// @notice Hospital approval revoked.
    event HospitalRevoked(address indexed hospital);
    /// @notice Hospital daily cap updated.
    event HospitalDailyCapSet(address indexed hospital, uint256 dailyCap);
    /// @notice Policy created or updated.
    event PolicySet(address indexed patient, uint256 maxCoverage, uint64 expiresAt, uint16 copayBps, bool active);
    /// @notice Auto-approval threshold updated.
    event AutoApproveLimitSet(uint256 limit);

    /// @notice Claim paid instantly.
    event ClaimPaid(
        address indexed patient,
        address indexed hospital,
        bytes32 indexed billId,
        bytes32 digest,
        uint256 billAmount,
        uint256 insurerShare,
        uint256 patientShare,
        address payee
    );

    /// @notice High-value claim queued for review.
    event PendingClaimSubmitted(bytes32 indexed digest, address indexed patient, address payee, uint256 insurerShare);
    /// @notice Pending claim approved and paid.
    event PendingClaimApproved(bytes32 indexed digest, address indexed approver);
    /// @notice Pending claim rejected; reservation released.
    event PendingClaimRejected(bytes32 indexed digest, address indexed rejector, bytes32 reasonCode);
    /// @notice Expired pending claim cancelled; reservation released.
    event PendingClaimCancelled(bytes32 indexed digest);

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyReviewer() {
        if (!hasRole(INSURER_ROLE, msg.sender) && !hasRole(AUDITOR_ROLE, msg.sender)) {
            revert NotAuthorizedReviewer();
        }
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    /**
     * @notice Initializes the vault.
     * @param usdc ERC-20 token used for payouts.
     * @param admin Initial default admin and insurer (cannot be zero).
     * @param adminDelay Delay in seconds for the two-step default admin transfer.
     * @param pendingExpiry Seconds before a pending claim can be cancelled by anyone.
     */
    constructor(address usdc, address admin, uint48 adminDelay, uint64 pendingExpiry)
        AccessControlDefaultAdminRules(adminDelay, admin)
        EIP712("HealthClaimVault", "1")
    {
        if (usdc == address(0) || admin == address(0)) revert ZeroAddress();
        if (pendingExpiry < MIN_PENDING_EXPIRY || pendingExpiry > MAX_PENDING_EXPIRY) {
            revert InvalidPendingExpiry();
        }

        USDC = IERC20(usdc);
        PENDING_EXPIRY = pendingExpiry;

        _grantRole(INSURER_ROLE, admin);
        _setRoleAdmin(INSURER_ROLE, DEFAULT_ADMIN_ROLE);
        _setRoleAdmin(HOSPITAL_ROLE, INSURER_ROLE);
        _setRoleAdmin(AUDITOR_ROLE, INSURER_ROLE);
    }

    // -------------------------------------------------------------------------
    // Role-management guards
    // -------------------------------------------------------------------------

    /// @dev HOSPITAL_ROLE can only change through approveHospital/revokeHospital so the
    ///      daily cap is always set and the audit events are always emitted.
    function grantRole(bytes32 role, address account) public override {
        if (role == HOSPITAL_ROLE) revert HospitalRoleManagedByVault();
        super.grantRole(role, account);
    }

    /// @dev See `grantRole`.
    function revokeRole(bytes32 role, address account) public override {
        if (role == HOSPITAL_ROLE) revert HospitalRoleManagedByVault();
        super.revokeRole(role, account);
    }

    /// @dev See `grantRole`.
    function renounceRole(bytes32 role, address account) public override {
        if (role == HOSPITAL_ROLE) revert HospitalRoleManagedByVault();
        super.renounceRole(role, account);
    }

    // -------------------------------------------------------------------------
    // Insurer Functions
    // -------------------------------------------------------------------------

    /**
     * @notice Deposits USDC into the vault (requires prior ERC-20 approval).
     * @param amount Amount of USDC (6 decimals) pulled from `msg.sender`.
     */
    function fundVault(uint256 amount) external onlyRole(INSURER_ROLE) {
        if (amount == 0) revert ZeroAmount();

        USDC.safeTransferFrom(msg.sender, address(this), amount);
        emit VaultFunded(msg.sender, amount);
    }

    /**
     * @notice Approves a hospital to sign claim bills and sets its daily payout cap.
     * @param hospital Wallet address of the hospital.
     * @param dailyCap Maximum insurer payout per UTC day (`0` means unlimited).
     */
    function approveHospital(address hospital, uint256 dailyCap) external onlyRole(INSURER_ROLE) {
        if (hospital == address(0)) revert ZeroAddress();

        _grantRole(HOSPITAL_ROLE, hospital);
        hospitalDailyCap[hospital] = dailyCap;
        emit HospitalApproved(hospital, dailyCap);
    }

    /**
     * @notice Revokes a hospital's role so unclaimed signed bills and queued claims are rejected.
     * @param hospital Wallet address of the hospital to revoke.
     */
    function revokeHospital(address hospital) external onlyRole(INSURER_ROLE) {
        if (hospital == address(0)) revert ZeroAddress();

        _revokeRole(HOSPITAL_ROLE, hospital);
        emit HospitalRevoked(hospital);
    }

    /**
     * @notice Updates the daily payout cap for a hospital (`0` means unlimited).
     * @param hospital Wallet address of the hospital.
     * @param dailyCap New daily cap in USDC base units.
     */
    function setHospitalDailyCap(address hospital, uint256 dailyCap) external onlyRole(INSURER_ROLE) {
        if (hospital == address(0)) revert ZeroAddress();

        hospitalDailyCap[hospital] = dailyCap;
        emit HospitalDailyCapSet(hospital, dailyCap);
    }

    /**
     * @notice Creates or updates a patient's policy without resetting claimed/reserved amounts.
     * @param patient Insured patient.
     * @param maxCoverage Maximum cumulative insurer payout.
     * @param expiresAt Expiry timestamp (must be in the future).
     * @param copayBps Patient co-pay in basis points (0 to 10,000).
     * @param active Whether the policy is active.
     */
    function setPolicy(address patient, uint256 maxCoverage, uint64 expiresAt, uint16 copayBps, bool active)
        external
        onlyRole(INSURER_ROLE)
    {
        if (patient == address(0)) revert ZeroAddress();
        if (maxCoverage == 0) revert ZeroAmount();
        if (expiresAt <= block.timestamp) revert InvalidPolicyExpiry();
        if (copayBps > BPS_DENOMINATOR) revert InvalidCopay();

        Policy storage policy = policies[patient];
        if (maxCoverage < policy.claimedAmount + policy.reservedAmount) {
            revert MaxCoverageBelowClaimed();
        }

        policy.maxCoverage = maxCoverage;
        policy.expiresAt = expiresAt;
        policy.copayBps = copayBps;
        policy.active = active;

        emit PolicySet(patient, maxCoverage, expiresAt, copayBps, active);
    }

    /**
     * @notice Sets the max `insurerShare` paid instantly without review.
     * @param limit New threshold in USDC base units.
     */
    function setAutoApproveLimit(uint256 limit) external onlyRole(INSURER_ROLE) {
        autoApproveLimit = limit;
        emit AutoApproveLimitSet(limit);
    }

    /**
     * @notice Withdraws excess USDC while keeping `totalPendingLiability` fully backed.
     * @param to Recipient address.
     * @param amount Amount of USDC to withdraw.
     */
    function withdrawUnused(address to, uint256 amount) external onlyRole(INSURER_ROLE) {
        if (to == address(0)) revert ZeroAddress();
        if (amount == 0) revert ZeroAmount();

        uint256 balance = USDC.balanceOf(address(this));
        if (amount > balance || balance - amount < totalPendingLiability) {
            revert InsufficientVaultBalance();
        }

        USDC.safeTransfer(to, amount);
        emit VaultWithdrawn(msg.sender, to, amount);
    }

    /// @notice Pauses claim submissions and pending-claim approvals.
    function pause() external onlyRole(INSURER_ROLE) {
        _pause();
    }

    /// @notice Unpauses the vault.
    function unpause() external onlyRole(INSURER_ROLE) {
        _unpause();
    }

    // -------------------------------------------------------------------------
    // Public Claim Entry Points
    // -------------------------------------------------------------------------

    /**
     * @notice Submits a single hospital-signed ClaimBill for instant payout or review.
     * @param bill The ClaimBill signed by `bill.hospital`.
     * @param signature The ECDSA signature over the EIP-712 digest.
     */
    function submitClaim(ClaimBill calldata bill, bytes calldata signature) external nonReentrant whenNotPaused {
        _processClaim(bill, signature);
    }

    /**
     * @notice Atomically submits up to 10 ClaimBills for a single patient.
     * @dev Reverts the whole batch if any bill fails. Transfers are per bill because
     *      `payHospital` (and so the payee) can differ between bills.
     * @param bills ClaimBills (all must share the same `patient`).
     * @param signatures Matching hospital signatures.
     */
    function submitBatchClaims(ClaimBill[] calldata bills, bytes[] calldata signatures)
        external
        nonReentrant
        whenNotPaused
    {
        uint256 len = bills.length;
        if (len == 0) revert EmptyBatch();
        if (len != signatures.length) revert LengthMismatch();
        if (len > MAX_BATCH_SIZE) revert BatchTooLarge();

        address expectedPatient = bills[0].patient;
        for (uint256 i = 0; i < len; ++i) {
            if (bills[i].patient != expectedPatient) revert MixedPatients();
            _processClaim(bills[i], signatures[i]);
        }
    }

    // -------------------------------------------------------------------------
    // Pending Claim Management
    // -------------------------------------------------------------------------

    /**
     * @notice Approves a queued claim and pays its payee.
     * @dev Does not re-check policy expiry (valid when submitted) but DOES re-check that the
     *      hospital is still approved, so revoking a compromised hospital freezes its queue.
     * @param digest The EIP-712 digest identifying the pending claim.
     */
    function approvePendingClaim(bytes32 digest) external nonReentrant onlyReviewer whenNotPaused {
        PendingClaim storage pending = _closePending(digest, Status.Approved);
        if (!hasRole(HOSPITAL_ROLE, pending.hospital)) revert HospitalNotApproved();

        // Effects: move reserved share into permanent claimedAmount before the transfer.
        policies[pending.patient].claimedAmount += pending.insurerShare;

        // Interaction last (CEI).
        USDC.safeTransfer(pending.payee, pending.insurerShare);
        emit PendingClaimApproved(digest, msg.sender);
    }

    /**
     * @notice Rejects a pending claim and releases its reserved coverage, liquidity and hospital cap.
     * @dev Allowed while paused so reviewers can clear bad claims during an incident.
     *      The nullifier stays set, so a rejected bill cannot be resubmitted.
     * @param digest The EIP-712 digest identifying the pending claim.
     * @param reasonCode Off-chain reason identifier recorded in the event.
     */
    function rejectPendingClaim(bytes32 digest, bytes32 reasonCode) external onlyReviewer {
        PendingClaim storage pending = _closePending(digest, Status.Rejected);
        _refundHospitalCap(pending);

        emit PendingClaimRejected(digest, msg.sender, reasonCode);
    }

    /**
     * @notice Cancels a pending claim older than `PENDING_EXPIRY`. Callable by anyone.
     * @param digest The EIP-712 digest identifying the expired pending claim.
     */
    function cancelExpiredPending(bytes32 digest) external {
        PendingClaim storage pending = pendingClaims[digest];
        if (pending.status != Status.Pending) revert NotPending();
        if (block.timestamp <= uint256(pending.submittedAt) + PENDING_EXPIRY) revert PendingNotExpired();

        _closePending(digest, Status.Cancelled);
        _refundHospitalCap(pending);

        emit PendingClaimCancelled(digest);
    }

    // -------------------------------------------------------------------------
    // EIP-712 & View Helpers
    // -------------------------------------------------------------------------

    /**
     * @notice Computes the EIP-712 digest for a `ClaimBill`.
     * @param bill The ClaimBill to hash.
     * @return The 32-byte EIP-712 digest.
     */
    function hashClaimBill(ClaimBill calldata bill) external view returns (bytes32) {
        return _hashClaimBill(bill);
    }

    /**
     * @notice Returns the EIP-712 domain separator.
     * @return The 32-byte domain separator.
     */
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    /**
     * @notice Returns a patient's policy.
     * @param patient Patient address.
     * @return The stored `Policy`.
     */
    function getPolicy(address patient) external view returns (Policy memory) {
        return policies[patient];
    }

    /**
     * @notice Whether this hospital's bill ID has already been claimed or queued.
     * @param hospital Hospital that issued the bill.
     * @param billId The bill identifier.
     * @return True if already used.
     */
    function isBillClaimed(address hospital, bytes32 billId) external view returns (bool) {
        return claimedBillNullifiers[_nullifier(hospital, billId)];
    }

    /**
     * @notice Current USDC balance held by the vault.
     * @return Balance in 6-decimal base units.
     */
    function vaultBalance() external view returns (uint256) {
        return USDC.balanceOf(address(this));
    }

    /**
     * @notice Returns the queued claim for a digest.
     * @param digest The EIP-712 digest.
     * @return The `PendingClaim`.
     */
    function getPendingClaim(bytes32 digest) external view returns (PendingClaim memory) {
        return pendingClaims[digest];
    }

    /**
     * @notice Insurer share spent by a hospital during the current UTC day.
     * @param hospital Hospital address.
     * @return Total insurer-share USDC spent today.
     */
    function getHospitalSpentToday(address hospital) external view returns (uint256) {
        return hospitalSpentPerDay[hospital][block.timestamp / 1 days];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    /// @dev Identity of a bill: who issued it and its id (independent of amount/deadline).
    function _nullifier(address hospital, bytes32 billId) internal pure returns (bytes32) {
        return keccak256(abi.encode(hospital, billId));
    }

    /**
     * @dev Shared claim flow for `submitClaim` and `submitBatchClaims`. No `nonReentrant` here:
     *      the external entry points hold the guard.
     */
    function _processClaim(ClaimBill calldata bill, bytes calldata signature) internal {
        (bytes32 digest, uint256 insurerShare, uint256 patientShare) = _validateAndComputeClaim(bill, signature);

        address payee = bill.payHospital ? bill.hospital : bill.patient;

        // EFFECTS FIRST: consume the (hospital, billId) nullifier before any transfer.
        claimedBillNullifiers[_nullifier(bill.hospital, bill.billId)] = true;

        if (insurerShare <= autoApproveLimit) {
            // Instant payout (CEI: state updated before transfer).
            policies[bill.patient].claimedAmount += insurerShare;
            USDC.safeTransfer(payee, insurerShare);
            emit ClaimPaid(
                bill.patient, bill.hospital, bill.billId, digest, bill.amount, insurerShare, patientShare, payee
            );
        } else {
            // Queue: reserve coverage and liquidity; no transfer.
            pendingClaims[digest] = PendingClaim({
                patient: bill.patient,
                payee: payee,
                hospital: bill.hospital,
                billId: bill.billId,
                insurerShare: insurerShare,
                submittedAt: SafeCast.toUint64(block.timestamp),
                status: Status.Pending
            });
            policies[bill.patient].reservedAmount += insurerShare;
            totalPendingLiability += insurerShare;

            emit PendingClaimSubmitted(digest, bill.patient, payee, insurerShare);
        }
    }

    /// @dev Runs all validation checks, computes the co-pay split, and consumes the hospital daily cap.
    function _validateAndComputeClaim(ClaimBill calldata bill, bytes calldata signature)
        internal
        returns (bytes32 digest, uint256 insurerShare, uint256 patientShare)
    {
        // 1. Only the patient or the issuing hospital may submit.
        if (msg.sender != bill.patient && msg.sender != bill.hospital) revert NotAuthorizedSubmitter();

        // 2. Signature deadline.
        if (block.timestamp > bill.deadline) revert BillExpired();

        // 3. Non-zero gross amount.
        if (bill.amount == 0) revert ZeroAmount();

        // 4. One-time nullifier keyed by (hospital, billId), NOT by the digest.
        if (claimedBillNullifiers[_nullifier(bill.hospital, bill.billId)]) revert BillAlreadyClaimed();

        // 5. Signature + hospital approval AT CLAIM TIME (revoked hospitals are rejected).
        digest = _hashClaimBill(bill);
        if (ECDSA.recover(digest, signature) != bill.hospital) revert InvalidHospitalSignature();
        if (!hasRole(HOSPITAL_ROLE, bill.hospital)) revert HospitalNotApproved();

        // 6. Policy status.
        Policy storage policy = policies[bill.patient];
        if (!policy.active) revert PolicyInactive();
        if (block.timestamp > policy.expiresAt) revert PolicyExpired();

        // 7. Co-pay split. Patient share rounds UP so the insurer share rounds DOWN
        //    and rounding dust never leaks from the vault.
        patientShare = Math.mulDiv(bill.amount, policy.copayBps, BPS_DENOMINATOR, Math.Rounding.Ceil);
        insurerShare = bill.amount - patientShare;
        if (insurerShare == 0) revert ZeroAmount();

        // 8. Coverage across claimed + reserved.
        if (insurerShare > policy.maxCoverage - (policy.claimedAmount + policy.reservedAmount)) {
            revert CoverageExceeded();
        }

        // 9. Hospital daily cap (checked and consumed exactly once).
        _consumeHospitalCap(bill.hospital, insurerShare);

        // 10. Unencumbered liquidity.
        if (USDC.balanceOf(address(this)) < totalPendingLiability + insurerShare) {
            revert InsufficientVaultBalance();
        }
    }

    /// @dev Checks the hospital's daily cap (0 = unlimited) and records the spend. Always records,
    ///      so refunds on reject/cancel can never underflow.
    function _consumeHospitalCap(address hospital, uint256 share) internal {
        uint256 day = block.timestamp / 1 days;
        uint256 spent = hospitalSpentPerDay[hospital][day];
        uint256 cap = hospitalDailyCap[hospital];

        if (cap != UNLIMITED_DAILY_CAP && (spent > cap || share > cap - spent)) {
            revert HospitalDailyCapExceeded();
        }
        hospitalSpentPerDay[hospital][day] = spent + share;
    }

    /// @dev Refunds the cap of the day the claim was queued (not today).
    function _refundHospitalCap(PendingClaim storage pending) internal {
        hospitalSpentPerDay[pending.hospital][pending.submittedAt / 1 days] -= pending.insurerShare;
    }

    /// @dev Validates Pending status, sets the new status, and releases reservation + liability.
    function _closePending(bytes32 digest, Status newStatus) internal returns (PendingClaim storage pending) {
        pending = pendingClaims[digest];
        if (pending.status != Status.Pending) revert NotPending();

        pending.status = newStatus;
        policies[pending.patient].reservedAmount -= pending.insurerShare;
        totalPendingLiability -= pending.insurerShare;
    }

    /// @dev EIP-712 typed-data digest for `bill`.
    function _hashClaimBill(ClaimBill calldata bill) internal view returns (bytes32) {
        return _hashTypedDataV4(
            keccak256(
                abi.encode(
                    CLAIMBILL_TYPEHASH,
                    bill.patient,
                    bill.hospital,
                    bill.amount,
                    bill.billId,
                    bill.deadline,
                    bill.payHospital
                )
            )
        );
    }
}
