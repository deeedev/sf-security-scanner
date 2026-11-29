public with sharing class InjectionMultiline {
    public static List<Account> load(String name) {
        return Database.query(
            'SELECT Id FROM Account WHERE Name = \''
            + name
            + '\''
        );
    }
}
