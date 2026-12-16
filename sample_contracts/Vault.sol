// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title VulnerableVault
/// @notice Minimal sample target for whitebox security audit agent demo.
contract VulnerableVault {
    mapping(address => uint256) public balances;
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    // BUG 1: Classic CEI violation (reentrancy on external call before state update)
    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient balance");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
        unchecked {
            balances[msg.sender] -= amount;
        }
    }

    // BUG 2: Missing access control on emergency sweep
    function emergencySweep(address payable to) external {
        to.transfer(address(this).balance);
    }
}
