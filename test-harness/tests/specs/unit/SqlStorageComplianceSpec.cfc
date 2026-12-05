/**
 * Runs the storage compliance test against SqlTwoFactorStorage and a real database.
 */
component extends="tests.resources.ITwoFactorStorageComplianceTest" {

    boolean function usesDatabase() {
        return true;
    }

    private any function getStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
