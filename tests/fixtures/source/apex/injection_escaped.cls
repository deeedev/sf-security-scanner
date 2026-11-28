public with sharing class InjectionEscaped {
    public static List<Account> load(String name) {
        return Database.query('SELECT Id FROM Account WHERE Name = \'' + String.escapeSingleQuotes(name) + '\'');
    }
}
