public without sharing class SFSEC_Vuln_GuestController {
    @AuraEnabled
    public static String go(String name) {
        String password = 'not-a-real-password';
        String access = 'AKIAEXAMPLEFAKE00000';
        String q = 'SELECT Id FROM Account WHERE Name = \'' + name + '\'';
        List<Account> rows = Database.query(q);
        Account blank = [SELECT Id FROM Account WHERE Name = :name];
        insert blank;
        System.debug(password);
        Blob digest = Crypto.generateDigest('MD5', Blob.valueOf(name));
        HttpRequest req = new HttpRequest();
        req.setEndpoint('http://example.com/sfsec-vuln');
        Id hardcoded = '001000000000001';
        String next = ApexPages.currentPage().getParameters().get('url');
        PageReference target = new PageReference(next);
        return target.getUrl()
            + String.valueOf(rows.size())
            + String.valueOf(digest.size())
            + String.valueOf(hardcoded)
            + access
            + req.getEndpoint();
    }
}
