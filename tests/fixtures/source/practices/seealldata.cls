@IsTest(SeeAllData=true)
private class SFSEC_Tests {
    @IsTest
    static void readsOrg() {
        Account row = [SELECT Id FROM Account LIMIT 1];
        System.debug(row);
    }

    static void helper() {
        System.debug('not a test');
    }
}
