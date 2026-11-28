public with sharing class Safe {
    public static String go(String name) {
        // without sharing
        /* Database.query(name + 'x'); */
        String note = 'without sharing';
        String q = 'SELECT Id FROM Account WHERE Name = \'' + String.escapeSingleQuotes(name) + '\'';
        List<Account> rows = Database.query(q);
        Account blank = [SELECT Id FROM Account WHERE Name = :name WITH USER_MODE];
        if (Schema.sObjectType.Account.isCreateable()) {
            insert as user blank;
        }
        System.debug('password');
        Blob digest = Crypto.generateDigest('SHA256', Blob.valueOf('ok'));
        HttpRequest req = new HttpRequest();
        req.setEndpoint('https://billing.example.test/hook');
        PageReference target = new PageReference('/home/page');
        return note + rows.size() + digest + req + target;
    }
}
