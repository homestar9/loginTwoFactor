/**
 * Runs login's provider compliance test with a delivered method listed first, on SQL storage
 * and a real database.
 */
component extends="tests.specs.unit.ProviderComplianceSentMemorySpec" {

    boolean function usesDatabase() {
        return true;
    }

    private any function buildStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
