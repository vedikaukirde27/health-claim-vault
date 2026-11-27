# EIP-712 Typed Data Specification — HealthClaimVault

## Domain
- **name**: "HealthClaimVault"
- **version**: "1" (verify exact ersion string in HealthClaimVault constructor/domain separator)
- **chainId**: 11155111 (Sepolia)
- **verifyingContract**: <HealthClaimVault contract address>

## Primary Type: ClaimBill
| Field | Solidity Type | Description |
| --- | --- | --- |
| patient | ddress | Insured patient address |
| hospital | ddress | Approved hospital address & signer |
| mount | uint256 | Claim bill amount in MockUSDC smallest units (6 decimals) |
| illId | ytes32 | Unique invoice/bill identifier (keccak256 hash) |
| deadline | uint256 | Unix timestamp after which the bill expires |
| payHospital | ool | 	rue for cashless payout to hospital; alse for reimbursement to patient |
