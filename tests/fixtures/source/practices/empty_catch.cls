public class SFSEC_Catch {
    public static void run() {
        try {
            Integer value = 1;
            System.debug(value);
        } catch (Exception ex) {
            // ignored
        }
    }
}
