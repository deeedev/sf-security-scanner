public without sharing class Leak {
    @AuraEnabled
    public static String go(String name) {
        String password = 'hunter2secret';
        String access = 'AKIAEXAMPLEKEY000000';
        String q = 'SELECT Id FROM Account WHERE Name = \'' + name + '\'';
        List<Account> rows = Database.query(q);
        Account blank = [SELECT Id FROM Account WHERE Name = :name];
        insert blank;
        System.debug(password);
        Blob digest = Crypto.generateDigest('MD5', Blob.valueOf(name));
        HttpRequest req = new HttpRequest();
        req.setEndpoint('http://plain.example.test/hook');
        Id hardcoded = '001000000000001';
        String next = ApexPages.currentPage().getParameters().get('url');
        PageReference target = new PageReference(next);
        return target.getUrl();
    }
}
