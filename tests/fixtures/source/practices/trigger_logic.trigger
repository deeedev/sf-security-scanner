trigger SFSEC_Account_Logic on Account (before insert) {
    Account row = Trigger.new[0];
    if (row.Name == null) {
        row.Name = 'x';
    }
    Account found = [
        SELECT Id
        FROM Account
        WHERE Id = :row.Id
    ];
    update found;
}
