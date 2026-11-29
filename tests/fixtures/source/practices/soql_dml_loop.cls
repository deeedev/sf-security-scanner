public class SFSEC_Bulk {
    public void run(List<Account> rows) {
        for (Account row : rows) {
            Account found = [
                SELECT Id
                FROM Account
                WHERE Id = :row.Id
            ];
            update found;
        }
    }
}
