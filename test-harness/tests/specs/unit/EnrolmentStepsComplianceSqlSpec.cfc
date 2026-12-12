/**
 * Runs cblogin's ITwoFactorEnrolmentSteps compliance test against the provider, on SQL
 * storage and a real database.
 */
component extends="tests.resources.ITwoFactorEnrolmentStepsComplianceTest" {

    boolean function usesDatabase() {
        return true;
    }

    private any function buildStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
