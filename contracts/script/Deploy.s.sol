// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {HealthClaimVault} from "../src/HealthClaimVault.sol";

contract Deploy is Script {
    function run() external returns (MockUSDC usdc, HealthClaimVault vault) {
        address deployer = msg.sender;

        // Production: 1 day / 7 days. Demo: set ADMIN_DELAY=300 and PENDING_EXPIRY=3600 in the shell.
        uint48 adminDelay = uint48(vm.envOr("ADMIN_DELAY", uint256(1 days)));
        uint64 pendingExpiry = uint64(vm.envOr("PENDING_EXPIRY", uint256(7 days)));

        vm.startBroadcast();
        usdc = new MockUSDC();
        vault = new HealthClaimVault(address(usdc), deployer, adminDelay, pendingExpiry);
        vm.stopBroadcast();

        console2.log("chainId       :", block.chainid);
        console2.log("MockUSDC      :", address(usdc));
        console2.log("Vault         :", address(vault));
        console2.log("Deploy block  :", block.number);
        console2.log("Admin delay   :", adminDelay);
        console2.log("Pending expiry:", pendingExpiry);
    }
}
