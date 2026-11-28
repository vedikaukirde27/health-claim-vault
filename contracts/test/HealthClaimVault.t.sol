// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;


import {console2} from "forge-std/console2.sol";
import {IAccessControlDefaultAdminRules} from "@openzeppelin/contracts/access/extensions/IAccessControlDefaultAdminRules.sol";
import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {
    IAccessControlDefaultAdminRules
} from "@openzeppelin/contracts/access/extensions/IAccessControlDefaultAdminRules.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {Pausable} from "@openzeppelin/contracts/utils/Pausable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {HealthClaimVault} from "../src/HealthClaimVault.sol";

/**
 * @title ReentrantMockERC20
 * @notice Test-only ERC-20 token that triggers a callback on `transfer()` to test reentrancy guards.
 */
contract ReentrantMockERC20 is ERC20 {
    constructor() ERC20("Reentrant Mock USDC", "rmUSDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function transfer(address to, uint256 value) public override returns (bool) {
        bool ok = super.transfer(to, value);
        if (to.code.length > 0) {
            MaliciousPatient(to).onTokenTransfer();
        }
        return ok;
    }
}

/**
 * @title MaliciousPatient
 * @notice Test-only receiver attempting to re-enter `submitClaim` during token transfer.
 */
contract MaliciousPatient {
    HealthClaimVault public vault;
    HealthClaimVault.ClaimBill public storedBill;
    bytes public storedSignature;
    bool public reentered;
    bool public stateUpdatedBeforeTransfer;

    constructor(HealthClaimVault _vault) {
        vault = _vault;
    }

    function attack(HealthClaimVault.ClaimBill calldata bill, bytes calldata sig) external {
        storedBill = bill;
        storedSignature = sig;
        vault.submitClaim(bill, sig);
    }

    function onTokenTransfer() external {
        HealthClaimVault.Policy memory policy = vault.getPolicy(address(this));
        stateUpdatedBeforeTransfer =
            vault.isBillClaimed(storedBill.hospital, storedBill.billId) && (policy.claimedAmount == storedBill.amount);

        if (!reentered) {
            reentered = true;
            try vault.submitClaim(storedBill, storedSignature) {
                revert("Reentrancy should have failed");
            } catch (bytes memory reason) {
                bytes4 selector;
                assembly {
                    selector := mload(add(reason, 32))
                }
                require(selector == ReentrancyGuard.ReentrancyGuardReentrantCall.selector, "Unexpected revert reason");
            }
        }
    }
}

/**
 * @title VaultHandler
 * @notice Stateful invariant handler exercising deposits, claims, queue approvals/rejections/cancellations,
 *         and withdrawals across multiple patients.
 */
contract VaultHandler is Test {
    MockUSDC public usdc;
    HealthClaimVault public vault;
    address public insurer;
    address public auditor;
    address public hospital;
    uint256 public hospitalPk;

    address[] public patients;
    bytes32[] public pendingDigests;
    uint256 public billCounter;
    uint256 public instantCount;
    uint256 public queuedCount;
    uint256 public approvedCount;
    uint256 public rejectedCount;
    uint256 public cancelledCount;

    constructor(
        MockUSDC _usdc,
        HealthClaimVault _vault,
        address _insurer,
        address _auditor,
        address _hospital,
        uint256 _hospitalPk
    ) {
        usdc = _usdc;
        vault = _vault;
        insurer = _insurer;
        auditor = _auditor;
        hospital = _hospital;
        hospitalPk = _hospitalPk;

        for (uint256 i = 0; i < 3; ++i) {
            address p = address(uint160(0x1000 + i));
            patients.push(p);
            vm.prank(insurer);
            vault.setPolicy(p, 50_000 * 1e6, uint64(block.timestamp + 365 days), 1000, true);
        }
    }

    function fundVault(uint256 rawAmount) external {
        uint256 amount = bound(rawAmount, 1, 20_000 * 1e6);
        usdc.mint(insurer, amount);
        vm.startPrank(insurer);
        usdc.approve(address(vault), amount);
        vault.fundVault(amount);
        vm.stopPrank();
    }

    function submitClaim(uint256 patientSeed, uint256 rawAmount, bool payHospital) external {
        address p = patients[patientSeed % patients.length];
        HealthClaimVault.Policy memory pol = vault.getPolicy(p);
        uint256 remainingCov = pol.maxCoverage - (pol.claimedAmount + pol.reservedAmount);
        uint256 availableLiq = vault.vaultBalance() - vault.totalPendingLiability();
        if (remainingCov < 2 || availableLiq < 2) return;

        uint256 maxBill = remainingCov < availableLiq ? remainingCov : availableLiq;
        uint256 amount = bound(rawAmount, 2, maxBill);

        ++billCounter;
        HealthClaimVault.ClaimBill memory bill = HealthClaimVault.ClaimBill({
            patient: p,
            hospital: hospital,
            amount: amount,
            billId: keccak256(abi.encodePacked("INV-INVARIANT", billCounter)),
            deadline: block.timestamp + 1 days,
            payHospital: payHospital
        });

        bytes32 digest = vault.hashClaimBill(bill);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(hospitalPk, digest);
        bytes memory sig = abi.encodePacked(r, s, v);

        vm.prank(p);
        vault.submitClaim(bill, sig);
        if (vault.getPendingClaim(digest).status == HealthClaimVault.Status.Pending) {
            pendingDigests.push(digest);
            ++queuedCount;
        } else {
            ++instantCount;
        }
    }

    function approvePending(uint256 indexSeed) external {
        if (pendingDigests.length == 0) return;
        bytes32 digest = pendingDigests[indexSeed % pendingDigests.length];
        if (vault.getPendingClaim(digest).status != HealthClaimVault.Status.Pending) return;

        vm.prank(auditor);
        vault.approvePendingClaim(digest);
        ++approvedCount;
    }

    function rejectPending(uint256 indexSeed) external {
        if (pendingDigests.length == 0) return;
        bytes32 digest = pendingDigests[indexSeed % pendingDigests.length];
        if (vault.getPendingClaim(digest).status != HealthClaimVault.Status.Pending) return;

        vm.prank(auditor);
        vault.rejectPendingClaim(digest, keccak256("INV_REJECT"));
        ++rejectedCount;
    }

    function cancelExpired(uint256 indexSeed) external {
        if (pendingDigests.length == 0) return;
        bytes32 digest = pendingDigests[indexSeed % pendingDigests.length];
        HealthClaimVault.PendingClaim memory pc = vault.getPendingClaim(digest);
        if (pc.status != HealthClaimVault.Status.Pending) return;

        if (block.timestamp <= pc.submittedAt + vault.PENDING_EXPIRY()) {
            vm.warp(pc.submittedAt + vault.PENDING_EXPIRY() + 1);
            // Refresh patient policy expiry if warped far forward.
            vm.prank(insurer);
            vault.setPolicy(pc.patient, 50_000 * 1e6, uint64(block.timestamp + 365 days), 1000, true);
        }
        vault.cancelExpiredPending(digest);
        ++cancelledCount;
    }

    function withdrawUnused(uint256 rawAmount) external {
        uint256 freeBalance = vault.vaultBalance() - vault.totalPendingLiability();
        if (freeBalance == 0) return;
        uint256 amount = bound(rawAmount, 1, freeBalance);
        vm.prank(insurer);
        vault.withdrawUnused(insurer, amount);
    }

    function getPatients() external view returns (address[] memory) {
        return patients;
    }
}

/**
 * @title HealthClaimVaultTest
 * @notice Comprehensive unit, co-pay, cashless, queue, daily-cap, batch, admin, reentrancy, and fuzz tests.
 */
contract HealthClaimVaultTest is Test {
    MockUSDC internal usdc;
    HealthClaimVault internal vault;

    address internal insurer = makeAddr("insurer");
    address internal auditor = makeAddr("auditor");
    address internal patient = makeAddr("patient");
    address internal patient2 = makeAddr("patient2");
    address internal outsider = makeAddr("outsider");
    address internal newAdmin = makeAddr("newAdmin");

    uint256 internal hospitalPk;
    address internal hospital;

    uint256 internal unapprovedPk;
    address internal unapprovedSigner;

    uint256 internal constant INITIAL_FUND = 50_000 * 1e6;
    uint256 internal constant MAX_COVERAGE = 10_000 * 1e6;
    uint256 internal constant AUTO_APPROVE_LIMIT = 2_000 * 1e6;
    uint256 internal constant DAILY_CAP = 5_000 * 1e6;
    uint64 internal policyExpiry;

    function setUp() public {
        hospitalPk = uint256(keccak256("health-claim-vault-hospital-test-key"));
        hospital = vm.addr(hospitalPk);

        unapprovedPk = uint256(keccak256("health-claim-vault-unapproved-test-key"));
        unapprovedSigner = vm.addr(unapprovedPk);

        usdc = new MockUSDC();
        vault = new HealthClaimVault(address(usdc), insurer, 1 days, 7 days);
        policyExpiry = uint64(block.timestamp + 30 days);

        usdc.mint(insurer, INITIAL_FUND);
        vm.startPrank(insurer);
        usdc.approve(address(vault), INITIAL_FUND);
        vault.fundVault(INITIAL_FUND);
        vault.approveHospital(hospital, 0); // Unlimited daily cap by default; cap tests override as needed.
        vault.grantRole(vault.AUDITOR_ROLE(), auditor);
        vault.setAutoApproveLimit(AUTO_APPROVE_LIMIT);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 0, true);
        vm.stopPrank();
    }
    // -------------------------------------------------------------------------
    // Shared Helpers
    // -------------------------------------------------------------------------

    function _makeBill(
        address _patient,
        address _hospital,
        uint256 _amount,
        bytes32 _billId,
        uint256 _deadline,
        bool _payHospital
    ) internal pure returns (HealthClaimVault.ClaimBill memory) {
        return HealthClaimVault.ClaimBill({
            patient: _patient,
            hospital: _hospital,
            amount: _amount,
            billId: _billId,
            deadline: _deadline,
            payHospital: _payHospital
        });
    }

    function _signBill(HealthClaimVault targetVault, HealthClaimVault.ClaimBill memory bill, uint256 signerPk)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = targetVault.hashClaimBill(bill);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(signerPk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _submitPendingBill(uint256 amount, bytes32 billId, bool payHospital)
        internal
        returns (bytes32 digest, HealthClaimVault.ClaimBill memory bill)
    {
        bill = _makeBill(patient, hospital, amount, billId, block.timestamp + 1 days, payHospital);
        digest = vault.hashClaimBill(bill);
        bytes memory sig = _signBill(vault, bill, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(bill, sig);
    }

    // -------------------------------------------------------------------------
    // 1. Happy Path (Patient Payee, 0 Co-pay)
    // -------------------------------------------------------------------------

    function test_Core1_HappyPathPatientPayeeZeroCopay() public {
        uint256 claimAmount = 1_200 * 1e6;
        bytes32 billId = keccak256("INV-001");
        HealthClaimVault.ClaimBill memory bill =
            _makeBill(patient, hospital, claimAmount, billId, block.timestamp + 1 days, false);
        bytes memory sig = _signBill(vault, bill, hospitalPk);
        bytes32 digest = vault.hashClaimBill(bill);

        uint256 patientBefore = usdc.balanceOf(patient);
        uint256 vaultBefore = vault.vaultBalance();

        vm.expectEmit(true, true, true, true, address(vault));
        emit HealthClaimVault.ClaimPaid(patient, hospital, billId, digest, claimAmount, claimAmount, 0, patient);

        vm.prank(patient);
        vault.submitClaim(bill, sig);

        assertEq(usdc.balanceOf(patient), patientBefore + claimAmount);
        assertEq(vault.vaultBalance(), vaultBefore - claimAmount);
        assertTrue(vault.isBillClaimed(hospital, billId));
        assertEq(vault.getPolicy(patient).claimedAmount, claimAmount);
    }

    // -------------------------------------------------------------------------
    // 2. Duplicate Claim
    // -------------------------------------------------------------------------

    function test_Core2_DuplicateClaimReverts() public {
        HealthClaimVault.ClaimBill memory bill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-DUP"), block.timestamp + 1 days, false);
        bytes memory sig = _signBill(vault, bill, hospitalPk);

        vm.prank(patient);
        vault.submitClaim(bill, sig);

        vm.expectRevert(HealthClaimVault.BillAlreadyClaimed.selector);
        vm.prank(patient);
        vault.submitClaim(bill, sig);
    }

    // -------------------------------------------------------------------------
    // 3. Signature Validation Cases
    // -------------------------------------------------------------------------

    function test_Core3_WrongUnapprovedRevokedAndMalformedSignaturesRevert() public {
        // 3a. Wrong signer.
        HealthClaimVault.ClaimBill memory bill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-SIG-1"), block.timestamp + 1 days, false);
        bytes memory wrongSig = _signBill(vault, bill, unapprovedPk);
        vm.expectRevert(HealthClaimVault.InvalidHospitalSignature.selector);
        vm.prank(patient);
        vault.submitClaim(bill, wrongSig);

        // 3b. Valid ECDSA signer that is not an approved hospital.
        HealthClaimVault.ClaimBill memory unapprovedBill =
            _makeBill(patient, unapprovedSigner, 500 * 1e6, keccak256("INV-SIG-2"), block.timestamp + 1 days, false);
        bytes memory unapprovedSig = _signBill(vault, unapprovedBill, unapprovedPk);
        vm.expectRevert(HealthClaimVault.HospitalNotApproved.selector);
        vm.prank(patient);
        vault.submitClaim(unapprovedBill, unapprovedSig);

        // 3c. Hospital revoked after signing.
        bytes memory validSig = _signBill(vault, bill, hospitalPk);
        vm.prank(insurer);
        vault.revokeHospital(hospital);
        vm.expectRevert(HealthClaimVault.HospitalNotApproved.selector);
        vm.prank(patient);
        vault.submitClaim(bill, validSig);

        // Re-approve hospital for malformed test.
        vm.prank(insurer);
        vault.approveHospital(hospital, 0);

        // 3d. Malformed signature (invalid length).
        bytes memory malformedSig = hex"1234";
        vm.expectRevert(abi.encodeWithSelector(ECDSA.ECDSAInvalidSignatureLength.selector, malformedSig.length));
        vm.prank(patient);
        vault.submitClaim(bill, malformedSig);
    }

    // -------------------------------------------------------------------------
    // 4. Third-Party Submitter
    // -------------------------------------------------------------------------

    function test_Core4_ThirdPartySubmitterReverts() public {
        HealthClaimVault.ClaimBill memory bill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-3P"), block.timestamp + 1 days, false);
        bytes memory sig = _signBill(vault, bill, hospitalPk);

        vm.expectRevert(HealthClaimVault.NotAuthorizedSubmitter.selector);
        vm.prank(outsider);
        vault.submitClaim(bill, sig);
    }

    // -------------------------------------------------------------------------
    // 5. Expired Bill, Expired Policy, Inactive Policy, Zero Amount
    // -------------------------------------------------------------------------

    function test_Core5_ExpiredBillPolicyInactiveAndZeroAmountRevert() public {
        // Expired bill deadline.
        uint256 deadline = block.timestamp + 1 hours;
        HealthClaimVault.ClaimBill memory expiredBill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-EXP-BILL"), deadline, false);
        bytes memory expiredSig = _signBill(vault, expiredBill, hospitalPk);

        vm.warp(deadline + 1);
        vm.expectRevert(HealthClaimVault.BillExpired.selector);
        vm.prank(patient);
        vault.submitClaim(expiredBill, expiredSig);

        // Zero amount.
        HealthClaimVault.ClaimBill memory zeroBill =
            _makeBill(patient, hospital, 0, keccak256("INV-ZERO"), block.timestamp + 1 days, false);
        bytes memory zeroSig = _signBill(vault, zeroBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vm.prank(patient);
        vault.submitClaim(zeroBill, zeroSig);

        // Inactive policy.
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 0, false);
        HealthClaimVault.ClaimBill memory activeBill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-INACT"), block.timestamp + 1 days, false);
        bytes memory activeSig = _signBill(vault, activeBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.PolicyInactive.selector);
        vm.prank(patient);
        vault.submitClaim(activeBill, activeSig);

        // Reactivate then warp past policyExpiry.
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 0, true);
        vm.warp(policyExpiry + 1);
        HealthClaimVault.ClaimBill memory lateBill =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-EXP-POL"), block.timestamp + 1 days, false);
        bytes memory lateSig = _signBill(vault, lateBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.PolicyExpired.selector);
        vm.prank(patient);
        vault.submitClaim(lateBill, lateSig);
    }

    // -------------------------------------------------------------------------
    // 6. Coverage & Vault Solvency
    // -------------------------------------------------------------------------

    function test_Core6_CoverageAndVaultBalanceLimits() public {
        vm.prank(insurer);
        vault.setAutoApproveLimit(MAX_COVERAGE + 1);

        // Single claim over maxCoverage.
        HealthClaimVault.ClaimBill memory overBill =
            _makeBill(patient, hospital, MAX_COVERAGE + 1, keccak256("INV-OVER"), block.timestamp + 1 days, false);
        bytes memory overSig = _signBill(vault, overBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.CoverageExceeded.selector);
        vm.prank(patient);
        vault.submitClaim(overBill, overSig);

        // Two cumulative claims exceeding maxCoverage.
        HealthClaimVault.ClaimBill memory b1 =
            _makeBill(patient, hospital, 6_000 * 1e6, keccak256("INV-C1"), block.timestamp + 1 days, false);
        HealthClaimVault.ClaimBill memory b2 =
            _makeBill(patient, hospital, 4_001 * 1e6, keccak256("INV-C2"), block.timestamp + 1 days, false);
        bytes memory sig1 = _signBill(vault, b1, hospitalPk);
        bytes memory sig2 = _signBill(vault, b2, hospitalPk);

        vm.prank(patient);
        vault.submitClaim(b1, sig1);

        vm.expectRevert(HealthClaimVault.CoverageExceeded.selector);
        vm.prank(patient);
        vault.submitClaim(b2, sig2);

        // Insufficient vault balance.
        uint256 remainingBalance = vault.vaultBalance();
        vm.prank(insurer);
        vault.withdrawUnused(insurer, remainingBalance - 100 * 1e6);

        HealthClaimVault.ClaimBill memory b3 =
            _makeBill(patient, hospital, 500 * 1e6, keccak256("INV-LIQ"), block.timestamp + 1 days, false);
        bytes memory sig3 = _signBill(vault, b3, hospitalPk);
        vm.expectRevert(HealthClaimVault.InsufficientVaultBalance.selector);
        vm.prank(patient);
        vault.submitClaim(b3, sig3);
    }

    // -------------------------------------------------------------------------
    // 7. Access Control & Pause
    // -------------------------------------------------------------------------

    function test_Core7_AccessControlForEveryRestrictedFunctionAndPause() public {
        bytes32 insurerRole = vault.INSURER_ROLE();
        bytes memory unauthorized =
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, outsider, insurerRole);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.fundVault(100 * 1e6);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.approveHospital(outsider, 0);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.revokeHospital(hospital);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.setHospitalDailyCap(hospital, 100 * 1e6);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 0, true);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.setAutoApproveLimit(100 * 1e6);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.withdrawUnused(outsider, 100 * 1e6);

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.pause();

        vm.expectRevert(unauthorized);
        vm.prank(outsider);
        vault.unpause();

        // Pause blocks claims; unpause restores them.
        HealthClaimVault.ClaimBill memory bill =
            _makeBill(patient, hospital, 100 * 1e6, keccak256("INV-PAUSE"), block.timestamp + 1 days, false);
        bytes memory sig = _signBill(vault, bill, hospitalPk);

        vm.prank(insurer);
        vault.pause();

        vm.expectRevert(Pausable.EnforcedPause.selector);
        vm.prank(patient);
        vault.submitClaim(bill, sig);

        vm.prank(insurer);
        vault.unpause();

        vm.prank(patient);
        vault.submitClaim(bill, sig);
        assertEq(usdc.balanceOf(patient), 100 * 1e6);
    }

    // -------------------------------------------------------------------------
    // 8. setPolicy Floor & State Preservation
    // -------------------------------------------------------------------------

    function test_Core8_SetPolicyCannotLowerBelowClaimedPlusReservedAndPreservesAmounts() public {
        // 1,000 claimed instantly + 3,000 reserved in pending = 4,000 used.
        HealthClaimVault.ClaimBill memory smallBill =
            _makeBill(patient, hospital, 1_000 * 1e6, keccak256("INV-P1"), block.timestamp + 1 days, false);
        bytes memory smallSig = _signBill(vault, smallBill, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(smallBill, smallSig);

        _submitPendingBill(3_000 * 1e6, keccak256("INV-P2"), false);

        vm.expectRevert(HealthClaimVault.MaxCoverageBelowClaimed.selector);
        vm.prank(insurer);
        vault.setPolicy(patient, 4_000 * 1e6 - 1, policyExpiry + 1 days, 0, true);

        // Updating maxCoverage >= 4,000 preserves claimedAmount and reservedAmount.
        vm.prank(insurer);
        vault.setPolicy(patient, 12_000 * 1e6, policyExpiry + 10 days, 500, true);

        HealthClaimVault.Policy memory pol = vault.getPolicy(patient);
        assertEq(pol.maxCoverage, 12_000 * 1e6);
        assertEq(pol.claimedAmount, 1_000 * 1e6);
        assertEq(pol.reservedAmount, 3_000 * 1e6);
        assertEq(pol.copayBps, 500);
    }

    // -------------------------------------------------------------------------
    // 9. Cashless Payouts & Tamper Protection
    // -------------------------------------------------------------------------

    function test_Cashless9_PayHospitalFlagTamperAndHospitalSubmission() public {
        uint256 amount = 1_000 * 1e6;

        // 1. Original bill signed by the hospital with payHospital = true.
        HealthClaimVault.ClaimBill memory cashlessBill =
            _makeBill(patient, hospital, amount, keccak256("INV-CASHLESS"), block.timestamp + 1 days, true);
        bytes memory cashlessSig = _signBill(vault, cashlessBill, hospitalPk);

        // 2. Construct a separate struct with payHospital flipped after signing (must revert).
        HealthClaimVault.ClaimBill memory tampered = HealthClaimVault.ClaimBill({
            patient: cashlessBill.patient,
            hospital: cashlessBill.hospital,
            amount: cashlessBill.amount,
            billId: cashlessBill.billId,
            deadline: cashlessBill.deadline,
            payHospital: false
        });
        vm.prank(patient);
        vm.expectRevert(HealthClaimVault.InvalidHospitalSignature.selector);
        vault.submitClaim(tampered, cashlessSig);

        // 3. Original bill with original signature submitted by the hospital pays hospital directly.
        uint256 hospitalBefore = usdc.balanceOf(hospital);
        uint256 patientBefore = usdc.balanceOf(patient);

        vm.prank(hospital);
        vault.submitClaim(cashlessBill, cashlessSig);

        assertEq(usdc.balanceOf(hospital), hospitalBefore + amount);
        assertEq(usdc.balanceOf(patient), patientBefore);
    }
    // -------------------------------------------------------------------------
    // 10. Co-Pay Math, Rounding & Limits
    // -------------------------------------------------------------------------

    function test_Copay10_RatesRoundingInvalidCopayAndInsurerShareAccounting() public {
        // Invalid copay (> 10_000 bps) reverts.
        vm.expectRevert(HealthClaimVault.InvalidCopay.selector);
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 10_001, true);

        // 100% copay (10_000 bps) leaves 0 insurerShare -> reverts ZeroAmount.
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 10_000, true);
        HealthClaimVault.ClaimBill memory fullCopayBill =
            _makeBill(patient, hospital, 1_000 * 1e6, keccak256("INV-CP-100"), block.timestamp + 1 days, false);
        bytes memory sigFull = _signBill(vault, fullCopayBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vm.prank(patient);
        vault.submitClaim(fullCopayBill, sigFull);

        // 10% copay (1000 bps): 1,000 USDC -> patientShare 100, insurerShare 900.
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 1000, true);
        HealthClaimVault.ClaimBill memory tenPctBill =
            _makeBill(patient, hospital, 1_000 * 1e6, keccak256("INV-CP-10"), block.timestamp + 1 days, false);
        bytes memory sigTen = _signBill(vault, tenPctBill, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(tenPctBill, sigTen);
        assertEq(usdc.balanceOf(patient), 900 * 1e6);
        assertEq(vault.getPolicy(patient).claimedAmount, 900 * 1e6);

        // Odd-amount rounding: 101 base units at 3333 bps.
        // ceil(101 * 3333 / 10000) = ceil(33.6633) = 34 patientShare; insurerShare = 67 (rounded down).
        vm.prank(insurer);
        vault.setPolicy(patient, MAX_COVERAGE, policyExpiry, 3333, true);
        HealthClaimVault.ClaimBill memory oddBill =
            _makeBill(patient, hospital, 101, keccak256("INV-CP-ODD"), block.timestamp + 1 days, false);
        bytes memory sigOdd = _signBill(vault, oddBill, hospitalPk);
        uint256 balBefore = usdc.balanceOf(patient);

        vm.prank(patient);
        vault.submitClaim(oddBill, sigOdd);

        assertEq(usdc.balanceOf(patient) - balBefore, 67);
        assertEq(vault.getPolicy(patient).claimedAmount, 900 * 1e6 + 67);
    }

    // -------------------------------------------------------------------------
    // 11. Auto-Approve Threshold Boundary
    // -------------------------------------------------------------------------

    function test_Queue11_AutoApproveBoundaryExactVsPlusOne() public {
        // Exactly at autoApproveLimit -> instant payout.
        HealthClaimVault.ClaimBill memory exactBill = _makeBill(
            patient, hospital, AUTO_APPROVE_LIMIT, keccak256("INV-BOUND-EXACT"), block.timestamp + 1 days, false
        );
        bytes memory exactSig = _signBill(vault, exactBill, hospitalPk);
        bytes32 exactDigest = vault.hashClaimBill(exactBill);

        vm.prank(patient);
        vault.submitClaim(exactBill, exactSig);

        assertEq(usdc.balanceOf(patient), AUTO_APPROVE_LIMIT);
        assertEq(uint8(vault.getPendingClaim(exactDigest).status), uint8(HealthClaimVault.Status.None));

        // 1 unit above autoApproveLimit -> queued with no transfer.
        (bytes32 queuedDigest,) = _submitPendingBill(AUTO_APPROVE_LIMIT + 1, keccak256("INV-BOUND-OVER"), false);

        assertEq(usdc.balanceOf(patient), AUTO_APPROVE_LIMIT);
        assertEq(uint8(vault.getPendingClaim(queuedDigest).status), uint8(HealthClaimVault.Status.Pending));
        assertEq(vault.totalPendingLiability(), AUTO_APPROVE_LIMIT + 1);
    }

    // -------------------------------------------------------------------------
    // 12. Queued Claim Lifecycle: Approve, Reject, Cancel Expired, Double Approve
    // -------------------------------------------------------------------------

    function test_Queue12_PendingClaimLifecycle() public {
        // 12a. Approve flow.
        (bytes32 d1,) = _submitPendingBill(3_000 * 1e6, keccak256("INV-Q1"), false);
        assertEq(vault.getPolicy(patient).reservedAmount, 3_000 * 1e6);
        assertEq(vault.totalPendingLiability(), 3_000 * 1e6);

        vm.expectEmit(true, true, false, true, address(vault));
        emit HealthClaimVault.PendingClaimApproved(d1, insurer);
        vm.prank(insurer);
        vault.approvePendingClaim(d1);

        assertEq(usdc.balanceOf(patient), 3_000 * 1e6);
        assertEq(vault.getPolicy(patient).reservedAmount, 0);
        assertEq(vault.getPolicy(patient).claimedAmount, 3_000 * 1e6);
        assertEq(vault.totalPendingLiability(), 0);
        assertEq(uint8(vault.getPendingClaim(d1).status), uint8(HealthClaimVault.Status.Approved));

        // Double approve reverts NotPending.
        vm.expectRevert(HealthClaimVault.NotPending.selector);
        vm.prank(insurer);
        vault.approvePendingClaim(d1);

        // 12b. Reject flow frees reservation and keeps nullifier blocked.
        (bytes32 d2, HealthClaimVault.ClaimBill memory bill2) =
            _submitPendingBill(2_500 * 1e6, keccak256("INV-Q2"), false);
        bytes memory sig2 = _signBill(vault, bill2, hospitalPk);

        bytes32 reason = keccak256("FRAUD_SUSPECTED");
        vm.expectEmit(true, true, false, true, address(vault));
        emit HealthClaimVault.PendingClaimRejected(d2, insurer, reason);
        vm.prank(insurer);
        vault.rejectPendingClaim(d2, reason);

        assertEq(vault.getPolicy(patient).reservedAmount, 0);
        assertEq(vault.totalPendingLiability(), 0);
        assertEq(uint8(vault.getPendingClaim(d2).status), uint8(HealthClaimVault.Status.Rejected));

        vm.expectRevert(HealthClaimVault.BillAlreadyClaimed.selector);
        vm.prank(patient);
        vault.submitClaim(bill2, sig2);

        // 12c. Cancel expired pending: fails before 7 days, succeeds for anyone after.
        (bytes32 d3,) = _submitPendingBill(2_500 * 1e6, keccak256("INV-Q3"), false);
        vm.expectRevert(HealthClaimVault.PendingNotExpired.selector);
        vm.prank(outsider);
        vault.cancelExpiredPending(d3);

        vm.warp(block.timestamp + 7 days + 1);
        vm.expectEmit(true, false, false, false, address(vault));
        emit HealthClaimVault.PendingClaimCancelled(d3);
        vm.prank(outsider);
        vault.cancelExpiredPending(d3);

        assertEq(vault.getPolicy(patient).reservedAmount, 0);
        assertEq(vault.totalPendingLiability(), 0);
        assertEq(uint8(vault.getPendingClaim(d3).status), uint8(HealthClaimVault.Status.Cancelled));
    }

    // -------------------------------------------------------------------------
    // 13. Queue Coverage, Liquidity & withdrawUnused Protection
    // -------------------------------------------------------------------------

    function test_Queue13_QueuedClaimsRespectLimitsAndWithdrawCannotDipIntoReserves() public {
        _submitPendingBill(6_000 * 1e6, keccak256("INV-QL1"), false);

        // Remaining coverage is 4,000; submitting 4,001 queued claim reverts CoverageExceeded.
        HealthClaimVault.ClaimBill memory overCovBill =
            _makeBill(patient, hospital, 4_001 * 1e6, keccak256("INV-QL2"), block.timestamp + 1 days, false);
        bytes memory overCovSig = _signBill(vault, overCovBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.CoverageExceeded.selector);
        vm.prank(patient);
        vault.submitClaim(overCovBill, overCovSig);

        // withdrawUnused cannot dip below totalPendingLiability (6,000).
        uint256 excess = vault.vaultBalance() - vault.totalPendingLiability();
        vm.expectRevert(HealthClaimVault.InsufficientVaultBalance.selector);
        vm.prank(insurer);
        vault.withdrawUnused(insurer, excess + 1);

        // Withdrawing exact excess succeeds; now vaultBalance == totalPendingLiability.
        vm.prank(insurer);
        vault.withdrawUnused(insurer, excess);
        assertEq(vault.vaultBalance(), vault.totalPendingLiability());

        // New queued claim reverts InsufficientVaultBalance because no unreserved liquidity remains.
        HealthClaimVault.ClaimBill memory noLiqBill =
            _makeBill(patient, hospital, 2_500 * 1e6, keccak256("INV-QL3"), block.timestamp + 1 days, false);
        bytes memory noLiqSig = _signBill(vault, noLiqBill, hospitalPk);
        vm.expectRevert(HealthClaimVault.InsufficientVaultBalance.selector);
        vm.prank(patient);
        vault.submitClaim(noLiqBill, noLiqSig);
    }

    // -------------------------------------------------------------------------
    // 14. Auditor Role & Pause Interaction
    // -------------------------------------------------------------------------

    function test_Queue14_AuditorPermissionsAndPausedApproveRevert() public {
        (bytes32 d1,) = _submitPendingBill(3_000 * 1e6, keccak256("INV-AUD1"), false);
        (bytes32 d2,) = _submitPendingBill(3_000 * 1e6, keccak256("INV-AUD2"), false);

        // Random address cannot approve or reject.
        vm.expectRevert(HealthClaimVault.NotAuthorizedReviewer.selector);
        vm.prank(outsider);
        vault.approvePendingClaim(d1);

        vm.expectRevert(HealthClaimVault.NotAuthorizedReviewer.selector);
        vm.prank(outsider);
        vault.rejectPendingClaim(d1, bytes32(0));

        // Paused vault blocks approvePendingClaim, but rejectPendingClaim still succeeds.
        vm.prank(insurer);
        vault.pause();

        vm.expectRevert(Pausable.EnforcedPause.selector);
        vm.prank(auditor);
        vault.approvePendingClaim(d1);

        vm.prank(auditor);
        vault.rejectPendingClaim(d2, keccak256("PAUSED_REJECT"));
        assertEq(uint8(vault.getPendingClaim(d2).status), uint8(HealthClaimVault.Status.Rejected));

        // Unpause and auditor approves d1.
        vm.prank(insurer);
        vault.unpause();

        vm.prank(auditor);
        vault.approvePendingClaim(d1);
        assertEq(uint8(vault.getPendingClaim(d1).status), uint8(HealthClaimVault.Status.Approved));
        assertEq(usdc.balanceOf(patient), 3_000 * 1e6);
    }

    // -------------------------------------------------------------------------
    // 15. Hospital Daily Cap
    // -------------------------------------------------------------------------

    function test_DailyCap15_BlocksOverflowResetsNextDayAndZeroIsUnlimited() public {
        vm.prank(insurer);
        vault.setAutoApproveLimit(10_000 * 1e6);
        vm.prank(insurer);
        vault.setHospitalDailyCap(hospital, DAILY_CAP); // 5,000 USDC/day.

        HealthClaimVault.ClaimBill memory b1 =
            _makeBill(patient, hospital, 3_500 * 1e6, keccak256("INV-DC1"), block.timestamp + 3 days, false);
        bytes memory sig1 = _signBill(vault, b1, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(b1, sig1);
        assertEq(vault.getHospitalSpentToday(hospital), 3_500 * 1e6);

        // Second claim of 1,501 crosses 5,000 daily cap.
        HealthClaimVault.ClaimBill memory b2 =
            _makeBill(patient, hospital, 1_501 * 1e6, keccak256("INV-DC2"), block.timestamp + 3 days, false);
        bytes memory sig2 = _signBill(vault, b2, hospitalPk);
        vm.expectRevert(HealthClaimVault.HospitalDailyCapExceeded.selector);
        vm.prank(patient);
        vault.submitClaim(b2, sig2);

        // Warp to next UTC day -> daily spent resets and claim succeeds.
        vm.warp(block.timestamp + 1 days);
        assertEq(vault.getHospitalSpentToday(hospital), 0);
        vm.prank(patient);
        vault.submitClaim(b2, sig2);
        assertEq(vault.getHospitalSpentToday(hospital), 1_501 * 1e6);

        // Cap 0 means unlimited.
        vm.prank(insurer);
        vault.setHospitalDailyCap(hospital, 0);
        HealthClaimVault.ClaimBill memory b3 =
            _makeBill(patient, hospital, 4_999 * 1e6, keccak256("INV-DC3"), block.timestamp + 3 days, false);
        bytes memory sig3 = _signBill(vault, b3, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(b3, sig3);
    }

    // -------------------------------------------------------------------------
    // 16. Batch Claims
    // -------------------------------------------------------------------------

    function test_Batch16_ValidAtomicRevertAndInputGuards() public {
        // 16a. Valid batch of 3 bills mixing payHospital true and false.
        HealthClaimVault.ClaimBill[] memory bills = new HealthClaimVault.ClaimBill[](3);
        bytes[] memory sigs = new bytes[](3);

        bills[0] = _makeBill(patient, hospital, 500 * 1e6, keccak256("BATCH-1"), block.timestamp + 1 days, false);
        bills[1] = _makeBill(patient, hospital, 700 * 1e6, keccak256("BATCH-2"), block.timestamp + 1 days, true);
        bills[2] = _makeBill(patient, hospital, 300 * 1e6, keccak256("BATCH-3"), block.timestamp + 1 days, false);
        for (uint256 i = 0; i < 3; ++i) {
            sigs[i] = _signBill(vault, bills[i], hospitalPk);
        }

        vm.prank(patient);
        vault.submitBatchClaims(bills, sigs);
        assertEq(usdc.balanceOf(patient), 800 * 1e6);
        assertEq(usdc.balanceOf(hospital), 700 * 1e6);

        // 16b. One bad bill reverts entire batch (bill 0 is NOT paid or marked claimed).
        HealthClaimVault.ClaimBill[] memory badBatch = new HealthClaimVault.ClaimBill[](2);
        bytes[] memory badSigs = new bytes[](2);
        badBatch[0] = _makeBill(patient, hospital, 400 * 1e6, keccak256("BATCH-GOOD"), block.timestamp + 1 days, false);
        badBatch[1] = _makeBill(patient, hospital, 0, keccak256("BATCH-BAD"), block.timestamp + 1 days, false);
        badSigs[0] = _signBill(vault, badBatch[0], hospitalPk);
        badSigs[1] = _signBill(vault, badBatch[1], hospitalPk);

        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vm.prank(patient);
        vault.submitBatchClaims(badBatch, badSigs);
        assertFalse(vault.isBillClaimed(hospital, badBatch[0].billId));
        // 16c. Empty batch.
        HealthClaimVault.ClaimBill[] memory emptyBills = new HealthClaimVault.ClaimBill[](0);
        bytes[] memory emptySigs = new bytes[](0);
        vm.expectRevert(HealthClaimVault.EmptyBatch.selector);
        vm.prank(patient);
        vault.submitBatchClaims(emptyBills, emptySigs);

        // 16d. Length mismatch.
        vm.expectRevert(HealthClaimVault.LengthMismatch.selector);
        vm.prank(patient);
        vault.submitBatchClaims(badBatch, emptySigs);

        // 16e. Batch > 10 bills.
        HealthClaimVault.ClaimBill[] memory bigBills = new HealthClaimVault.ClaimBill[](11);
        bytes[] memory bigSigs = new bytes[](11);
        vm.expectRevert(HealthClaimVault.BatchTooLarge.selector);
        vm.prank(patient);
        vault.submitBatchClaims(bigBills, bigSigs);

        // 16f. Mixed patients.
        vm.prank(insurer);
        vault.setPolicy(patient2, MAX_COVERAGE, policyExpiry, 0, true);
        HealthClaimVault.ClaimBill[] memory mixedBills = new HealthClaimVault.ClaimBill[](2);
        bytes[] memory mixedSigs = new bytes[](2);
        mixedBills[0] = _makeBill(patient, hospital, 100 * 1e6, keccak256("MIX-1"), block.timestamp + 1 days, false);
        mixedBills[1] = _makeBill(patient2, hospital, 100 * 1e6, keccak256("MIX-2"), block.timestamp + 1 days, false);
        mixedSigs[0] = _signBill(vault, mixedBills[0], hospitalPk);
        mixedSigs[1] = _signBill(vault, mixedBills[1], hospitalPk);

        vm.expectRevert(HealthClaimVault.MixedPatients.selector);
        vm.prank(patient);
        vault.submitBatchClaims(mixedBills, mixedSigs);
    }

    // -------------------------------------------------------------------------
    // 17. Two-Step Delayed Default Admin Transfer
    // -------------------------------------------------------------------------

    function test_Admin17_DefaultAdminTransferTwoStepWithDelay() public {
        vm.prank(insurer);
        vault.beginDefaultAdminTransfer(newAdmin);

        // Accepting before 1 day delay elapses reverts.
        vm.expectRevert();
        vm.prank(newAdmin);
        vault.acceptDefaultAdminTransfer();

        // Warp past 1 day delay -> accept succeeds.
        vm.warp(block.timestamp + 1 days + 1);
        vm.prank(newAdmin);
        vault.acceptDefaultAdminTransfer();

        assertEq(vault.defaultAdmin(), newAdmin);
        assertTrue(vault.hasRole(vault.DEFAULT_ADMIN_ROLE(), newAdmin));
        assertFalse(vault.hasRole(vault.DEFAULT_ADMIN_ROLE(), insurer));
    }

    // -------------------------------------------------------------------------
    // 18. Reentrancy Protection
    // -------------------------------------------------------------------------

    function test_Security18_ReentrancyBlockedAndStateUpdatedBeforeTransfer() public {
        ReentrantMockERC20 callbackToken = new ReentrantMockERC20();
        HealthClaimVault reentrantVault = new HealthClaimVault(address(callbackToken), insurer, 1 days, 7 days);
        MaliciousPatient attacker = new MaliciousPatient(reentrantVault);

        uint256 amount = 1_000 * 1e6;
        callbackToken.mint(insurer, 5_000 * 1e6);

        vm.startPrank(insurer);
        callbackToken.approve(address(reentrantVault), 5_000 * 1e6);
        reentrantVault.fundVault(5_000 * 1e6);
        reentrantVault.approveHospital(hospital, 0);
        reentrantVault.setAutoApproveLimit(5_000 * 1e6);
        reentrantVault.setPolicy(address(attacker), 5_000 * 1e6, policyExpiry, 0, true);
        vm.stopPrank();

        HealthClaimVault.ClaimBill memory bill =
            _makeBill(address(attacker), hospital, amount, keccak256("INV-REENTER"), block.timestamp + 1 days, false);
        bytes memory sig = _signBill(reentrantVault, bill, hospitalPk);

        attacker.attack(bill, sig);

        assertTrue(attacker.reentered());
        assertTrue(attacker.stateUpdatedBeforeTransfer());
        assertEq(callbackToken.balanceOf(address(attacker)), amount);
        assertEq(reentrantVault.getPolicy(address(attacker)).claimedAmount, amount);
    }

    // -------------------------------------------------------------------------
    // 19. Fuzz: Co-pay, Coverage & Liquidity Invariants
    // -------------------------------------------------------------------------

    function _setupFuzzVault(uint256 fundAmount, uint256 coverageLimit, uint16 copayBps, uint256 autoLimit)
        internal
        returns (HealthClaimVault fuzzVault, address fuzzPatient)
    {
        MockUSDC fuzzUsdc = new MockUSDC();
        fuzzVault = new HealthClaimVault(address(fuzzUsdc), insurer, 1 days, 7 days);
        fuzzPatient = makeAddr("fuzzPatient");

        fuzzUsdc.mint(insurer, fundAmount);
        vm.startPrank(insurer);
        fuzzUsdc.approve(address(fuzzVault), fundAmount);
        fuzzVault.fundVault(fundAmount);
        fuzzVault.approveHospital(hospital, 0);
        fuzzVault.setAutoApproveLimit(autoLimit);
        fuzzVault.setPolicy(fuzzPatient, coverageLimit, policyExpiry, copayBps, true);
        vm.stopPrank();
    }

    function _attemptFuzzClaim(HealthClaimVault targetVault, address targetPatient, uint256 billAmount, bytes32 billId)
        internal
        returns (uint256 addedClaimed, uint256 addedReserved)
    {
        HealthClaimVault.Policy memory pol = targetVault.getPolicy(targetPatient);
        uint256 share =
            billAmount - Math.mulDiv(billAmount, pol.copayBps, targetVault.BPS_DENOMINATOR(), Math.Rounding.Ceil);
        uint256 remCov = pol.maxCoverage - (pol.claimedAmount + pol.reservedAmount);
        uint256 remLiq = targetVault.vaultBalance() - targetVault.totalPendingLiability();
        bool shouldSucceed = share > 0 && share <= remCov && share <= remLiq;

        HealthClaimVault.ClaimBill memory bill =
            _makeBill(targetPatient, hospital, billAmount, billId, block.timestamp + 1 days, false);
        bytes memory sig = _signBill(targetVault, bill, hospitalPk);

        if (shouldSucceed) {
            vm.prank(targetPatient);
            targetVault.submitClaim(bill, sig);
            if (share <= targetVault.autoApproveLimit()) {
                return (share, 0);
            }
            return (0, share);
        }

        vm.prank(targetPatient);
        vm.expectRevert();
        targetVault.submitClaim(bill, sig);
        return (0, 0);
    }

    function testFuzz_CopayCoverageAndVaultBalanceInvariants(
        uint256 fundAmount,
        uint256 coverageLimit,
        uint16 copayBps,
        uint256 autoLimit,
        uint256 amount1,
        uint256 amount2
    ) public {
        fundAmount = bound(fundAmount, 1, 5_000_000 * 1e6);
        coverageLimit = bound(coverageLimit, 1, 5_000_000 * 1e6);
        copayBps = uint16(bound(copayBps, 0, 9_999));
        autoLimit = bound(autoLimit, 0, 5_000_000 * 1e6);
        amount1 = bound(amount1, 1, 5_000_000 * 1e6);
        amount2 = bound(amount2, 1, 5_000_000 * 1e6);

        (HealthClaimVault fuzzVault, address fuzzPatient) =
            _setupFuzzVault(fundAmount, coverageLimit, copayBps, autoLimit);

        (uint256 paidTotal, uint256 reservedTotal) =
            _attemptFuzzClaim(fuzzVault, fuzzPatient, amount1, keccak256("FZ-1"));
        (uint256 p2, uint256 r2) = _attemptFuzzClaim(fuzzVault, fuzzPatient, amount2, keccak256("FZ-2"));
        paidTotal += p2;
        reservedTotal += r2;

        HealthClaimVault.Policy memory pol = fuzzVault.getPolicy(fuzzPatient);
        assertLe(pol.claimedAmount + pol.reservedAmount, pol.maxCoverage);
        assertLe(paidTotal, fundAmount);
        assertEq(pol.claimedAmount, paidTotal);
        assertEq(pol.reservedAmount, reservedTotal);
        assertEq(fuzzVault.totalPendingLiability(), reservedTotal);
        assertGe(fuzzVault.vaultBalance(), fuzzVault.totalPendingLiability());
    }

    function test_Fix1_HospitalRoleCannotBeGrantedOrRevokedDirectly() public {
        bytes32 role = vault.HOSPITAL_ROLE(); // cache: external call in args would consume expectRevert

        vm.startPrank(insurer);
        vm.expectRevert(HealthClaimVault.HospitalRoleManagedByVault.selector);
        vault.grantRole(role, outsider);
        vm.expectRevert(HealthClaimVault.HospitalRoleManagedByVault.selector);
        vault.revokeRole(role, hospital);
        vm.stopPrank();

        vm.prank(hospital);
        vm.expectRevert(HealthClaimVault.HospitalRoleManagedByVault.selector);
        vault.renounceRole(role, hospital);

        // the official path still works
        vm.prank(insurer);
        vault.approveHospital(outsider, 1_000 * 1e6);
        assertTrue(vault.hasRole(role, outsider));
    }

    function test_Fix2_SameBillIdWithDifferentAmountCannotBeClaimedTwice() public {
        bytes32 billId = keccak256("BILL-SAME-ID");

        HealthClaimVault.ClaimBill memory firstBill =
            _makeBill(patient, hospital, 500 * 1e6, billId, block.timestamp + 1 days, false);
        bytes memory firstSig = _signBill(vault, firstBill, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(firstBill, firstSig);
        assertTrue(vault.isBillClaimed(hospital, billId));

        // Same billId, different amount -> different digest, but SAME nullifier.
        HealthClaimVault.ClaimBill memory secondBill =
            _makeBill(patient, hospital, 600 * 1e6, billId, block.timestamp + 1 days, false);
        bytes memory secondSig = _signBill(vault, secondBill, hospitalPk);

        vm.expectRevert(HealthClaimVault.BillAlreadyClaimed.selector);
        vm.prank(patient);
        vault.submitClaim(secondBill, secondSig);
    }

    function test_Fix3_RevokedHospitalQueuedClaimCannotBeApproved() public {
        (bytes32 digest,) = _submitPendingBill(3_000 * 1e6, keccak256("BILL-FIX3"), false);

        vm.prank(insurer);
        vault.revokeHospital(hospital);

        vm.expectRevert(HealthClaimVault.HospitalNotApproved.selector);
        vm.prank(auditor);
        vault.approvePendingClaim(digest);

        // Reject still works and releases the reservation.
        vm.prank(auditor);
        vault.rejectPendingClaim(digest, keccak256("HOSPITAL_REVOKED"));
        assertEq(vault.totalPendingLiability(), 0);
        assertEq(vault.getPolicy(patient).reservedAmount, 0);
    }

    function test_Fix4_RejectAndCancelRefundDailyCap() public {
        uint256 day0 = block.timestamp / 1 days;

        vm.prank(insurer);
        vault.setHospitalDailyCap(hospital, DAILY_CAP); // 5,000

        // Two queued claims (both above the 2,000 auto-approve limit): 2,500 + 2,400 = 4,900.
        (bytes32 d1,) = _submitPendingBill(2_500 * 1e6, keccak256("BILL-FIX4-1"), false);
        (bytes32 d2,) = _submitPendingBill(2_400 * 1e6, keccak256("BILL-FIX4-2"), false);
        assertEq(vault.getHospitalSpentToday(hospital), 4_900 * 1e6);

        // Rejecting d2 refunds its 2,400.
        vm.prank(auditor);
        vault.rejectPendingClaim(d2, keccak256("REJECTED"));
        assertEq(vault.getHospitalSpentToday(hospital), 2_500 * 1e6);

        // An instant 2,000 claim now fits under the cap (2,500 + 2,000 = 4,500).
        HealthClaimVault.ClaimBill memory bill3 =
            _makeBill(patient, hospital, 2_000 * 1e6, keccak256("BILL-FIX4-3"), block.timestamp + 1 days, false);
        bytes memory sig3 = _signBill(vault, bill3, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(bill3, sig3);
        assertEq(vault.getHospitalSpentToday(hospital), 4_500 * 1e6);

        // Cancel d1 after expiry, on a LATER day: the refund must go to the day it was queued.
        vm.warp(block.timestamp + 7 days + 1);
        vault.cancelExpiredPending(d1);
        assertEq(vault.hospitalSpentPerDay(hospital, day0), 2_000 * 1e6);
    }

    function test_Fix5_UnlimitedDailyCapStillTracksSpendForLaterRefund() public {
        // Cap is 0 (unlimited) from setUp, but spend must still be recorded.
        (bytes32 digest,) = _submitPendingBill(4_000 * 1e6, keccak256("BILL-FIX5"), false);
        assertEq(vault.getHospitalSpentToday(hospital), 4_000 * 1e6);

        vm.prank(auditor);
        vault.rejectPendingClaim(digest, keccak256("REFUND-UNLIMITED"));
        assertEq(vault.getHospitalSpentToday(hospital), 0);
    }

    function test_Branch_ZeroAddressAndZeroAmountGuards() public {
        // Zero USDC address in constructor.
        vm.expectRevert(HealthClaimVault.ZeroAddress.selector);
        new HealthClaimVault(address(0), insurer, 1 days, 7 days);

        // Zero admin address in constructor (reverts via AccessControlDefaultAdminRules).
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControlDefaultAdminRules.AccessControlInvalidDefaultAdmin.selector,
                address(0)
            )
        );
        new HealthClaimVault(address(usdc), address(0), 1 days, 7 days);

        // Zero hospital address in approveHospital.
        vm.prank(insurer);
        vm.expectRevert(HealthClaimVault.ZeroAddress.selector);
        vault.approveHospital(address(0), 0);

        // Zero patient address in setPolicy.
        vm.prank(insurer);
        vm.expectRevert(HealthClaimVault.ZeroAddress.selector);
        vault.setPolicy(address(0), MAX_COVERAGE, policyExpiry, 0, true);

        // Zero amount in fundVault.
        vm.prank(insurer);
        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vault.fundVault(0);

        // Zero amount in withdrawUnused.
        vm.prank(insurer);
        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vault.withdrawUnused(insurer, 0);
    }
    // ---------------------------------------------------------------------
    // Coverage: guards not yet exercised
    // ---------------------------------------------------------------------

    function test_Cov_ConstructorExpiryBounds() public {
        vm.expectRevert(HealthClaimVault.InvalidPendingExpiry.selector);
        new HealthClaimVault(address(usdc), insurer, 1 days, 30 minutes);

        vm.expectRevert(HealthClaimVault.InvalidPendingExpiry.selector);
        new HealthClaimVault(address(usdc), insurer, 1 days, 8 days);

        HealthClaimVault minV = new HealthClaimVault(address(usdc), insurer, 1 hours, 1 hours);
        HealthClaimVault maxV = new HealthClaimVault(address(usdc), insurer, 1 hours, 7 days);
        assertEq(minV.PENDING_EXPIRY(), 1 hours);
        assertEq(maxV.PENDING_EXPIRY(), 7 days);
    }

    function test_Cov_SetPolicyGuards() public {
        uint64 nowTs = uint64(block.timestamp);
        vm.startPrank(insurer);

        vm.expectRevert(HealthClaimVault.ZeroAmount.selector);
        vault.setPolicy(patient, 0, policyExpiry, 0, true);

        vm.expectRevert(HealthClaimVault.InvalidPolicyExpiry.selector);
        vault.setPolicy(patient, MAX_COVERAGE, nowTs, 0, true);

        vm.stopPrank();
    }

    function test_Cov_ZeroAddressAndWithdrawGuards() public {
        uint256 tooMuch = vault.vaultBalance() + 1; // cache: external call must not sit between expectRevert and the target call

        vm.startPrank(insurer);

        vm.expectRevert(HealthClaimVault.ZeroAddress.selector);
        vault.revokeHospital(address(0));

        vm.expectRevert(HealthClaimVault.ZeroAddress.selector);
        vault.setHospitalDailyCap(address(0), 1);

        vm.expectRevert(HealthClaimVault.InsufficientVaultBalance.selector);
        vault.withdrawUnused(insurer, tooMuch);

        vm.stopPrank();
    }

    function test_Cov_NotPendingOnUnknownDigest() public {
        bytes32 ghost = bytes32(uint256(1));

        vm.expectRevert(HealthClaimVault.NotPending.selector);
        vm.prank(auditor);
        vault.approvePendingClaim(ghost);

        vm.expectRevert(HealthClaimVault.NotPending.selector);
        vm.prank(auditor);
        vault.rejectPendingClaim(ghost, bytes32(0));

        vm.expectRevert(HealthClaimVault.NotPending.selector);
        vm.prank(outsider);
        vault.cancelExpiredPending(ghost);
    }

    function test_Cov_CapLoweredBelowAlreadySpentBlocksClaims() public {
        // Cap is 0 (unlimited) from setUp, so this 1,500 is recorded as spend.
        HealthClaimVault.ClaimBill memory b1 =
            _makeBill(patient, hospital, 1_500 * 1e6, keccak256("COV-CAP-1"), block.timestamp + 1 days, false);
        bytes memory s1 = _signBill(vault, b1, hospitalPk);
        vm.prank(patient);
        vault.submitClaim(b1, s1);

        // Insurer now sets a cap BELOW what was already spent today.
        vm.prank(insurer);
        vault.setHospitalDailyCap(hospital, 1_000 * 1e6);

        HealthClaimVault.ClaimBill memory b2 =
            _makeBill(patient, hospital, 100 * 1e6, keccak256("COV-CAP-2"), block.timestamp + 1 days, false);
        bytes memory s2 = _signBill(vault, b2, hospitalPk);
        vm.expectRevert(HealthClaimVault.HospitalDailyCapExceeded.selector);
        vm.prank(patient);
        vault.submitClaim(b2, s2);
    }

    function test_Cov_DomainSeparatorMatchesEip712Spec() public view {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("HealthClaimVault")),
                keccak256(bytes("1")),
                block.chainid,
                address(vault)
            )
        );
        assertEq(vault.domainSeparator(), expected);
    }
}

/**
 * @title HealthClaimVaultInvariantTest
 * @notice Stateful invariant suite verifying vault solvency and pending reservation accounting.
 */
contract HealthClaimVaultInvariantTest is Test {
    MockUSDC internal usdc;
    HealthClaimVault internal vault;
    VaultHandler internal handler;

    address internal insurer = makeAddr("invInsurer");
    address internal auditor = makeAddr("invAuditor");
    uint256 internal hospitalPk;
    address internal hospital;

    function setUp() public {
        hospitalPk = uint256(keccak256("invariant-hospital-key"));
        hospital = vm.addr(hospitalPk);

        usdc = new MockUSDC();
        vault = new HealthClaimVault(address(usdc), insurer, 1 days, 7 days);

        vm.startPrank(insurer);
        vault.approveHospital(hospital, 0);
        vault.grantRole(vault.AUDITOR_ROLE(), auditor);
        vault.setAutoApproveLimit(1_000 * 1e6);
        vm.stopPrank();

        handler = new VaultHandler(usdc, vault, insurer, auditor, hospital, hospitalPk);
        targetContract(address(handler));
    }

    function invariant_VaultBalanceCoversPendingLiabilityAndMatchesReservedSum() public view {
        uint256 vaultBal = vault.vaultBalance();
        uint256 pendingLiab = vault.totalPendingLiability();
        assertGe(vaultBal, pendingLiab);

        address[] memory pts = handler.getPatients();
        uint256 sumReserved = 0;
        for (uint256 i = 0; i < pts.length; ++i) {
            sumReserved += vault.getPolicy(pts[i]).reservedAmount;
        }
        assertEq(sumReserved, pendingLiab);
    }

    function afterInvariant() public view {
        console2.log("instant  ", handler.instantCount());
        console2.log("queued   ", handler.queuedCount());
        console2.log("approved ", handler.approvedCount());
        console2.log("rejected ", handler.rejectedCount());
        console2.log("cancelled", handler.cancelledCount());
    }
}
