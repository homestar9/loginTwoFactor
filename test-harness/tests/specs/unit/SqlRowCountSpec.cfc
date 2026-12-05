/**
 * SqlTwoFactorStorage decides "did my UPDATE win?" from the number of rows the statement
 * changed. That is what makes a code single use and the lockout safe against parallel
 * requests. This spec proves every engine reports that number, for 1 row and for 0 rows,
 * inside a transaction.
 */
component extends="tests.resources.BaseSpec" {

    boolean function usesDatabase() {
        return true;
    }

    function run() {

        describe( "The affected-row count of an UPDATE", function() {

            beforeEach( function() {
                userId = "rowcount-" & createUUID();
                queryExecute(
                    "INSERT INTO twoFactorUser ( userId, failedCount, lockedUntil ) VALUES ( :userId, 0, 0 )",
                    { userId : { value : userId, cfsqltype : "varchar" } }
                );
            } );

            it( "is 1 when the condition matches and 0 when it does not", function() {
                var matched = {};
                queryExecute(
                    "UPDATE twoFactorUser SET failedCount = failedCount + 1 WHERE userId = :userId AND lockedUntil <= :now",
                    { userId : { value : userId, cfsqltype : "varchar" }, now : { value : 100, cfsqltype : "bigint" } },
                    { result : "local.matched" }
                );

                var missed = {};
                queryExecute(
                    "UPDATE twoFactorUser SET failedCount = failedCount + 1 WHERE userId = :userId AND lockedUntil > :now",
                    { userId : { value : userId, cfsqltype : "varchar" }, now : { value : 100, cfsqltype : "bigint" } },
                    { result : "local.missed" }
                );

                expect( matched ).toHaveKey( "recordCount" );
                expect( matched.recordCount ).toBe( 1 );
                expect( missed ).toHaveKey( "recordCount" );
                expect( missed.recordCount ).toBe( 0 );
            } );

            it( "is reported for a DELETE too", function() {
                var removed = {};
                queryExecute(
                    "DELETE FROM twoFactorUser WHERE userId = :userId",
                    { userId : { value : userId, cfsqltype : "varchar" } },
                    { result : "local.removed" }
                );

                expect( removed ).toHaveKey( "recordCount" );
                expect( removed.recordCount ).toBe( 1 );
            } );

        } );

    }

}
