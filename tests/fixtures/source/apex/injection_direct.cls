public with sharing class InjectionDirect {
    public static List<Account> load(String name) {
        return Database.query('SELECT Id FROM Account WHERE Name = \'' + name + '\'');
    }
}
