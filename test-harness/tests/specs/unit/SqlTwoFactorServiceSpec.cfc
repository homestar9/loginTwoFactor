/**
 * Runs every TwoFactorService spec against SqlTwoFactorStorage and a real database.
 */
component extends="tests.specs.unit.TwoFactorServiceSpec" {

    boolean function usesDatabase() {
        return true;
    }

    private any function buildStorage() {
        return getInstance( "SqlTwoFactorStorage@loginTwoFactor" );
    }

}
