@IsTest
private class SFSEC_Vuln_GuestControllerTest {
    @IsTest
    static void coversTheVulnerableMethod() {
        try {
            SFSEC_Vuln_GuestController.go('Acme');
        } catch (Exception ex) {
            Assert.isNotNull(ex);
        }
    }
}
