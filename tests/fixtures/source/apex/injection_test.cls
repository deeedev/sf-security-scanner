@IsTest
private class InjectionTest {
    @AuraEnabled
    public static void goes(String name) {
        String password = 'hunter2secret';
        Database.query('SELECT Id FROM Account WHERE Name = \'' + name + '\'');
        insert new Account(Name = name);
        System.debug(password);
    }
}
