// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title MockUSDC
 * @notice A simple 6-decimal ERC-20 stablecoin mock used to simulate USDC payouts.
 * @dev FOR TESTNET DEMOS ONLY, never deploy to mainnet.
 *      Anyone can mint tokens freely so judges, testers, and scripts can fund the
 *      insurer vault without needing real funds or a centralized faucet.
 */
contract MockUSDC is ERC20 {
    /**
     * @notice Sets the token name to "Mock USDC" and symbol to "mUSDC".
     */
    constructor() ERC20("Mock USDC", "mUSDC") {}

    /**
     * @notice Returns 6 decimals to match real Circle USDC (instead of the ERC-20 default of 18).
     * @return The number of decimal places used for token amounts (6).
     */
    function decimals() public pure override returns (uint8) {
        // Real USDC uses 6 decimals, meaning 1 USDC = 1_000_000 base units.
        return 6;
    }

    /**
     * @notice Mints new Mock USDC tokens to any address.
     * @dev FOR TESTNET DEMOS ONLY, never deploy to mainnet.
     *      This function is intentionally unrestricted so testnet demos can mint funds easily.
     * @param to The wallet or contract address that receives the newly minted tokens.
     * @param amount The amount of tokens to mint, measured in 6-decimal base units.
     */
    function mint(address to, uint256 amount) external {
        // OpenZeppelin's internal _mint handles zero-address checks and emits a Transfer event.
        _mint(to, amount);
    }
}
