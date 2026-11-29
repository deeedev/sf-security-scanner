public with sharing class InjectionQuotedTest {
    public static List<Account> load(String name) {
        String label = '@IsTest';
        // @IsTest
        return Database.query('SELECT Id FROM Account WHERE Name = \'' + name + '\'');
    }
}
