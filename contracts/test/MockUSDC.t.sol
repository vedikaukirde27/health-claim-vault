// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {MockUSDC} from "../src/MockUSDC.sol";

/**
 * @title MockUSDCTest
 * @notice Unit tests verifying MockUSDC decimals, metadata, and unrestricted minting.
 */
contract MockUSDCTest is Test {
    MockUSDC internal usdc;
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        usdc = new MockUSDC();
    }

    function test_MetadataAndDecimals() public view {
        assertEq(usdc.name(), "Mock USDC");
        assertEq(usdc.symbol(), "mUSDC");
        assertEq(usdc.decimals(), 6);
    }

    function test_MintUpdatesBalanceAndTotalSupply() public {
        uint256 amountAlice = 500_000_000; // 500 mUSDC
        uint256 amountBob = 1_250_000; // 1.25 mUSDC

        vm.prank(alice);
        usdc.mint(alice, amountAlice);

        vm.prank(bob);
        usdc.mint(bob, amountBob);

        assertEq(usdc.balanceOf(alice), amountAlice);
        assertEq(usdc.balanceOf(bob), amountBob);
        assertEq(usdc.totalSupply(), amountAlice + amountBob);
    }
}
