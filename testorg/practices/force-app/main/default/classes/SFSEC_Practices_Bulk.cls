public class SFSEC_Practices_Bulk {
    public static void run(List<SFSEC_Practices__c> rows) {
        for (SFSEC_Practices__c row : rows) {
            SFSEC_Practices__c found = [
                SELECT Id
                FROM SFSEC_Practices__c
                WHERE Id = :row.Id
            ];
            update found;
        }
    }
}
