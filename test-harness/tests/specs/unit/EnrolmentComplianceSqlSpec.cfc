/**
 * Runs cblogin's ITwoFactorEnrolment compliance test against the provider, on SQL storage
 * and a real database.
 */
component extends="tests.resources.ITwoFactorEnrolmentComplianceTest" {

    boolean function usesDatabase() {
        return true;
    }

    private any function buildStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
