public class SFSEC_Future {
    @future
    public static void ping(Id accountId) {
        System.debug(accountId);
    }

    public static void run(List<Id> ids) {
        for (Id accountId : ids) {
            ping(accountId);
        }
    }
}
