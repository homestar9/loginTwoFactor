/**
 * Runs login's provider compliance test against the provider on SQL storage and a real database.
 */
component extends="tests.resources.ITwoFactorProviderComplianceTest" {

    boolean function usesDatabase() {
        return true;
    }

    private any function buildStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
