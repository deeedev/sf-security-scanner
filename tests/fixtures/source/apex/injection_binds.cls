public with sharing class InjectionBinds {
    public static List<Account> load(String name) {
        String q = 'SELECT Id FROM Account WHERE Name = :name';
        return Database.queryWithBinds(q, new Map<String, Object>{'name' => name}, AccessLevel.USER_MODE);
    }
}
