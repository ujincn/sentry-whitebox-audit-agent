// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IVault {
    function balances(address user) external view returns (uint256);
}

/// @title RewardDistributor
/// @notice Minimal sample target demonstrating precision-loss and stale-balance bugs.
contract RewardDistributor {
    IVault public vault;
    uint256 public rewardRate = 1e18;
    mapping(address => uint256) public claimedAt;

    constructor(address _vault) {
        vault = IVault(_vault);
    }

    // BUG 3: No minimum lock duration & integer division truncation when stake < 1e18
    function calculateReward(address user) public view returns (uint256) {
        uint256 bal = vault.balances(user);
        uint256 elapsed = block.timestamp - claimedAt[user];
        return (bal / 1e18) * rewardRate * elapsed / 86400;
    }

    // BUG 4: Updates claimedAt only after external reward transfer without reentrancy guard
    function claim() external {
        uint256 reward = calculateReward(msg.sender);
        require(reward > 0, "Nothing to claim");
        (bool sent, ) = msg.sender.call{value: reward}("");
        require(sent, "Send failed");
        claimedAt[msg.sender] = block.timestamp;
    }

    receive() external payable {}
}
