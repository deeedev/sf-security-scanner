trigger SFSEC_Practices_Logic on SFSEC_Practices__c (before insert) {
    SFSEC_Practices__c row = Trigger.new[0];
    if (row.Name == null) {
        row.Name = 'x';
    }
}
