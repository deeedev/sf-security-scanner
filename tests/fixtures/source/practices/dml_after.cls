public class SFSEC_After {
    public void run(List<Account> rows) {
        for (Account row : rows) {
            row.Name = 'x';
        }
        update rows;
        Account locked = [SELECT Id FROM Account LIMIT 1 FOR UPDATE];
        System.debug(locked);
    }
}
