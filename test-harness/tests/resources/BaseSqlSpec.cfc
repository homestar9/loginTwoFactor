/**
 * Base class for specs that use the database. It creates the module's tables when they are
 * missing, and wraps every spec in a transaction that is rolled back, so nothing is left behind.
 *
 * A spec labelled "NoTransaction" runs outside that transaction and must clean up itself.
 */
component extends="tests.resources.BaseSpec" {

    /**
     * Run before all specs in a bundle.
     */
    function beforeAll() {
        super.beforeAll();
        queryExecute( fileRead( expandPath( "/loginTwoFactor/install/schema/sqlserver.sql" ) ) );
    }

    /**
     * Rolls back whatever a spec wrote.
     *
     * @aroundEach
     */
    function wrapInTransaction( spec ) {
        if ( arguments.spec.labels.findNoCase( "NoTransaction" ) ) {
            arguments.spec.body();
            return;
        }

        transaction action="begin" {
            try {
                arguments.spec.body();
            } catch ( any e ) {
                rethrow;
            } finally {
                transaction action="rollback";
            }
        }
    }

}
