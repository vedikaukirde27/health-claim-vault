// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Script, console2} from "forge-std/Script.sol";
import {MockUSDC} from "../src/MockUSDC.sol";
import {HealthClaimVault} from "../src/HealthClaimVault.sol";

/// Run as the insurer/admin (the deployer).
/// Env: VAULT, USDC, HOSPITAL, PATIENT, AUDITOR
contract Seed is Script {
    function run() external {
        address insurer = msg.sender;
        HealthClaimVault vault = HealthClaimVault(vm.envAddress("VAULT"));
        MockUSDC usdc = MockUSDC(vm.envAddress("USDC"));
        address hospital = vm.envAddress("HOSPITAL");
        address patient = vm.envAddress("PATIENT");
        address auditor = vm.envAddress("AUDITOR");

        vm.startBroadcast();

        usdc.mint(insurer, 1_000_000 * 1e6);
        usdc.approve(address(vault), type(uint256).max);
        vault.fundVault(500_000 * 1e6);

        vault.approveHospital(hospital, 10_000 * 1e6);
        vault.grantRole(vault.AUDITOR_ROLE(), auditor);
        vault.setAutoApproveLimit(2_000 * 1e6);
        vault.setPolicy(patient, 50_000 * 1e6, uint64(block.timestamp + 365 days), 1000, true);

        usdc.mint(patient, 1_000 * 1e6);

        vm.stopBroadcast();
        console2.log("Seeded. Vault balance:", usdc.balanceOf(address(vault)));
    }
}
