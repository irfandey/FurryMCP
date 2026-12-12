// SPDX-License-Identifier: MIT
// DELIBERATELY INSECURE: scanner fixture only. Never deploy or use with assets.
pragma solidity ^0.8.20;

contract InsecureVault {
    address public owner;

    constructor() {
        owner = tx.origin;
    }

    modifier onlyOwner() {
        require(tx.origin == owner, "not owner");
        _;
    }

    function execute(address target, bytes calldata data)
        external
        onlyOwner
        returns (bool success, bytes memory result)
    {
        (success, result) = target.delegatecall(data);
    }

    function emergencyStop() external onlyOwner {
        selfdestruct(payable(owner));
    }

    function insecureRandomness() external view returns (uint256) {
        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));
    }
}
