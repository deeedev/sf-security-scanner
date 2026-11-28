public with sharing class CrudSafe {
    @AuraEnabled
    public static List<Account> load(String name) {
        List<Account> rows = [SELECT Id FROM Account WHERE Name = :name WITH USER_MODE];
        if (Schema.sObjectType.Account.isCreateable()) {
            Account row = new Account(Name = name);
            insert as user row;
        }
        return rows;
    }
}
