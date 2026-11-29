@IsTest(SeeAllData=true)
private class SFSEC_Practices_Tests {
    @IsTest
    static void readsOrg() {
        List<SFSEC_Practices__c> rows = [SELECT Id FROM SFSEC_Practices__c LIMIT 1];
        System.debug(rows);
    }
}
