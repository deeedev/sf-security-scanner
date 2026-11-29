trigger SFSEC_Practices_Other on SFSEC_Practices__c (before update) {
    SFSEC_Practices_Bulk.run(Trigger.new);
}
