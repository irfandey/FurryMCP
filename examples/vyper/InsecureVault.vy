# @version 0.4.0
# DELIBERATELY INSECURE — local scanner/recon fixture only.
# Anyone can drain the contract; never deploy.

@external
@payable
def deposit():
    pass

@external
def withdraw_all():
    # Missing authorization and unchecked external-call/reentrancy review lead.
    raw_call(msg.sender, b"", value=self.balance)
