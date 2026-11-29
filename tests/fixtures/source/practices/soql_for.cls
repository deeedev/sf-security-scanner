public class SFSEC_SoqlFor {
    public void run() {
        for (List<Account> batch : [SELECT Id FROM Account]) {
            for (Account row : batch) {
                row.Name = 'kept';
            }
        }
        List<Account> rows = [SELECT Id FROM Account];
        update rows;
    }
}
