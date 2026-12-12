/**
 * Runs cblogin's ITwoFactorEnrolment compliance test for a site whose only set-up is emailed
 * codes. There, setting up is the same proof as the emailed proof code, so getMethods()
 * lists no proof method and the proof-method specs are skipped.
 */
component extends="tests.resources.ITwoFactorEnrolmentComplianceTest" {

    /**
     * offersOnlyEmailSetUp
     * Emailed codes are the only set-up on offer.
     */
    private boolean function offersOnlyEmailSetUp() {
        return true;
    }

}
