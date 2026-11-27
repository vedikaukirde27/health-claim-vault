# Health Claim Vault

`HealthClaimVault` is a Solidity smart contract system paired with `MockUSDC` that manages healthcare insurance policies, approved hospitals, EIP-712 signed hospital bills, co-pay splits, daily hospital caps, and a pending audit queue on EVM chains. Claims within the automatic approval limit settle immediately while larger claims enter a review queue that auditors or insurers can approve, reject, or expire.

```mermaid
flowchart LR
    H[Hospital Signer EOA] -->|Signs ClaimBill EIP-712| P[Patient / Submitter]
    P -->|submitClaim / submitBatchClaims| V[HealthClaimVault]
    V -->|Checks policy, nullifier, cap, autoApproveLimit| D{Within Limit & Cap?}
    D -->|Yes| PAY[Instant MockUSDC Payout]
    D -->|No| Q[Pending Claim Queue]
    A[Auditor / Insurer] -->|approvePendingClaim / rejectPendingClaim / cancelExpiredPending| Q
    Q --> PAY
    V <-->|ERC-20 transfers & balance| U[MockUSDC]