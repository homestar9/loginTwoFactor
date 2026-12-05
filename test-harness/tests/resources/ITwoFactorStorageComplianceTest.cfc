/**
 * ITwoFactorStorage compliance
 *
 * Checks that a storage keeps the promises in loginTwoFactor/interfaces/ITwoFactorStorage.cfc.
 * The module relies on them for single-use codes and the lockout, so a storage that fails
 * here is not safe to use.
 *
 * Hosts: copy this file into your own test suite, change `extends` to your own base spec,
 * and override getStorage() to return your storage. If your specs do not clean the
 * database between runs, that is fine: every spec here uses a brand new user id.
 *
 * This file is not collected by the runner (it is not under specs/). The bundles in
 * specs/unit/ extend it, once for each shipped storage.
 */
component extends="tests.resources.BaseSpec" {

    /**
     * getStorage
     * Returns the storage under test.
     */
    private any function getStorage() {
        return getInstance( "MemoryTwoFactorStorage@loginTwoFactor" );
    }

    function run() {

        describe( "ITwoFactorStorage compliance", function() {

            beforeEach( function() {
                storage = getStorage();
                // A new user for every spec. Ids are strings and need not be numbers.
                userId  = "spec-" & lCase( createUUID() );
                other   = "spec-" & lCase( createUUID() );
            } );

            afterEach( function() {
                storage.deleteUser( userId );
                storage.deleteUser( other );
            } );

            describe( "getUser()", function() {

                it( "returns an empty struct for a user with nothing stored", function() {
                    var record = storage.getUser( userId );

                    expect( record ).toBeStruct();
                    expect( record ).toBeEmpty();
                } );

                it( "returns the whole record once a method is saved", function() {
                    storage.savePendingMethod( userId, "totp", "encrypted-secret", "label001", 1000 );

                    var record = storage.getUser( userId );

                    expect( record.failedCount ).toBe( 0 );
                    expect( record.lockedUntil ).toBe( 0 );
                    expect( record.recoveryCodesRemaining ).toBe( 0 );
                    expect( record.methods ).toHaveKey( "totp" );
                    expect( record.methods.totp.secret ).toBe( "encrypted-secret" );
                    expect( record.methods.totp.keyLabel ).toBe( "label001" );
                    expect( record.methods.totp.lastStep ).toBe( 0 );
                    expect( record.methods.totp.confirmedAt ).toBe( 0 );
                } );

                it( "keeps each user's data apart", function() {
                    storage.savePendingMethod( userId, "totp", "secret-one", "label001", 1000 );
                    storage.savePendingMethod( other, "totp", "secret-two", "label001", 1000 );

                    expect( storage.getUser( userId ).methods.totp.secret ).toBe( "secret-one" );
                    expect( storage.getUser( other ).methods.totp.secret ).toBe( "secret-two" );
                } );

            } );

            describe( "savePendingMethod() and confirmMethod()", function() {

                it( "replaces an unfinished attempt", function() {
                    storage.savePendingMethod( userId, "totp", "first", "label001", 1000 );
                    storage.savePendingMethod( userId, "totp", "second", "label002", 1001 );

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.secret ).toBe( "second" );
                    expect( method.keyLabel ).toBe( "label002" );
                    expect( method.confirmedAt ).toBe( 0 );
                } );

                it( "confirms a pending method once, and records the step", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );

                    expect( storage.confirmMethod( userId, "totp", 55, 1010 ) ).toBeTrue();
                    expect( storage.confirmMethod( userId, "totp", 56, 1011 ) ).toBeFalse( "already confirmed" );

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.confirmedAt ).toBe( 1010 );
                    expect( method.lastStep ).toBe( 55 );
                } );

                it( "does not confirm a method that does not exist", function() {
                    expect( storage.confirmMethod( userId, "totp", 55, 1010 ) ).toBeFalse();

                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );

                    expect( storage.confirmMethod( userId, "sms", 55, 1010 ) ).toBeFalse();
                    expect( storage.confirmMethod( other, "totp", 55, 1010 ) ).toBeFalse();
                } );

                it( "NEVER overwrites a confirmed method", function() {
                    storage.savePendingMethod( userId, "totp", "confirmed-secret", "label001", 1000 );
                    storage.confirmMethod( userId, "totp", 55, 1010 );

                    storage.savePendingMethod( userId, "totp", "intruder", "label002", 1020 );

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.secret ).toBe( "confirmed-secret", "Overwriting a confirmed secret would lock the user out, or let someone swap in their own." );
                    expect( method.keyLabel ).toBe( "label001" );
                    expect( method.confirmedAt ).toBe( 1010 );
                    expect( method.lastStep ).toBe( 55 );
                } );

                it( "deletes one method and leaves the user's record", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                    storage.deleteMethod( userId, "totp" );
                    storage.deleteMethod( userId, "totp" );

                    var record = storage.getUser( userId );

                    expect( record ).notToBeEmpty();
                    expect( record.methods ).toBeEmpty();
                } );

            } );

            describe( "advanceStep()", function() {

                it( "accepts each step once, and only steps later than the last", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                    storage.confirmMethod( userId, "totp", 55, 1010 );

                    expect( storage.advanceStep( userId, "totp", 55 ) ).toBeFalse( "the step used to confirm" );
                    expect( storage.advanceStep( userId, "totp", 56 ) ).toBeTrue();
                    expect( storage.advanceStep( userId, "totp", 56 ) ).toBeFalse( "A step accepted twice means a code can be used twice." );
                    expect( storage.advanceStep( userId, "totp", 54 ) ).toBeFalse( "an older step" );
                    expect( storage.advanceStep( userId, "totp", 58 ) ).toBeTrue();
                    expect( storage.getUser( userId ).methods.totp.lastStep ).toBe( 58 );
                } );

                it( "refuses a method that is not confirmed or does not exist", function() {
                    expect( storage.advanceStep( userId, "totp", 56 ) ).toBeFalse();

                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );

                    expect( storage.advanceStep( userId, "totp", 56 ) ).toBeFalse( "pending" );
                } );

                it( "handles step numbers as large as today's", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                    storage.confirmMethod( userId, "totp", 59500000, 1785000000 );

                    expect( storage.advanceStep( userId, "totp", 59500001 ) ).toBeTrue();
                    expect( storage.getUser( userId ).methods.totp.lastStep ).toBe( 59500001 );
                    expect( storage.getUser( userId ).methods.totp.confirmedAt ).toBe( 1785000000 );
                } );

            } );

            describe( "registerAttempt() and clearFailures()", function() {

                beforeEach( function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                } );

                it( "refuses a user with no record", function() {
                    expect( storage.registerAttempt( other, 5, 2000, 2900 ) ).toBeFalse();
                    expect( storage.getUser( other ) ).toBeEmpty();
                } );

                it( "counts each attempt and locks at the maximum", function() {
                    for ( var i = 1; i <= 4; i++ ) {
                        expect( storage.registerAttempt( userId, 5, 2000, 2900 ) ).toBeTrue( "attempt #i#" );
                    }

                    expect( storage.getUser( userId ).failedCount ).toBe( 4 );
                    expect( storage.getUser( userId ).lockedUntil ).toBe( 0 );

                    expect( storage.registerAttempt( userId, 5, 2000, 2900 ) ).toBeTrue( "the fifth attempt is still allowed" );
                    expect( storage.getUser( userId ).failedCount ).toBe( 5 );
                    expect( storage.getUser( userId ).lockedUntil ).toBe( 2900 );
                } );

                it( "refuses every attempt while locked, and changes nothing", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        storage.registerAttempt( userId, 5, 2000, 2900 );
                    }

                    expect( storage.registerAttempt( userId, 5, 2001, 2901 ) ).toBeFalse( "Without this, a 6-digit code can be guessed." );
                    expect( storage.registerAttempt( userId, 5, 2899, 3799 ) ).toBeFalse();
                    expect( storage.getUser( userId ).failedCount ).toBe( 5 );
                    expect( storage.getUser( userId ).lockedUntil ).toBe( 2900 );
                } );

                it( "allows one attempt when the lock has run out, and locks again", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        storage.registerAttempt( userId, 5, 2000, 2900 );
                    }

                    expect( storage.registerAttempt( userId, 5, 2900, 3800 ) ).toBeTrue();
                    expect( storage.getUser( userId ).failedCount ).toBe( 6 );
                    expect( storage.getUser( userId ).lockedUntil ).toBe( 3800 );
                    expect( storage.registerAttempt( userId, 5, 2901, 3801 ) ).toBeFalse();
                } );

                it( "starts again from zero after clearFailures()", function() {
                    for ( var i = 1; i <= 5; i++ ) {
                        storage.registerAttempt( userId, 5, 2000, 2900 );
                    }

                    storage.clearFailures( userId );

                    expect( storage.getUser( userId ).failedCount ).toBe( 0 );
                    expect( storage.getUser( userId ).lockedUntil ).toBe( 0 );
                    expect( storage.registerAttempt( userId, 5, 2001, 2901 ) ).toBeTrue();
                    expect( storage.getUser( userId ).failedCount ).toBe( 1 );
                } );

                it( "does nothing when clearing a user with no record", function() {
                    storage.clearFailures( other );

                    expect( storage.getUser( other ) ).toBeEmpty();
                } );

            } );

            describe( "recovery codes", function() {

                beforeEach( function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                    storage.savePendingMethod( other, "totp", "secret", "label001", 1000 );
                    hashes = [ hash( "one", "SHA-256" ), hash( "two", "SHA-256" ), hash( "three", "SHA-256" ) ];
                } );

                it( "are counted while unused", function() {
                    storage.replaceRecoveryCodes( userId, hashes, 1000 );

                    expect( storage.getUser( userId ).recoveryCodesRemaining ).toBe( 3 );
                    expect( storage.getUser( other ).recoveryCodesRemaining ).toBe( 0 );
                } );

                it( "are each used once", function() {
                    storage.replaceRecoveryCodes( userId, hashes, 1000 );

                    expect( storage.consumeRecoveryCode( userId, hashes[ 2 ], 1100 ) ).toBeTrue();
                    expect( storage.consumeRecoveryCode( userId, hashes[ 2 ], 1101 ) ).toBeFalse( "A recovery code accepted twice is not single use." );
                    expect( storage.getUser( userId ).recoveryCodesRemaining ).toBe( 2 );
                } );

                it( "are refused when unknown, or when they belong to someone else", function() {
                    storage.replaceRecoveryCodes( userId, hashes, 1000 );

                    expect( storage.consumeRecoveryCode( userId, hash( "nope", "SHA-256" ), 1100 ) ).toBeFalse();
                    expect( storage.consumeRecoveryCode( other, hashes[ 1 ], 1100 ) ).toBeFalse();
                    expect( storage.getUser( userId ).recoveryCodesRemaining ).toBe( 3 );
                } );

                it( "are replaced as a whole set", function() {
                    storage.replaceRecoveryCodes( userId, hashes, 1000 );
                    storage.consumeRecoveryCode( userId, hashes[ 1 ], 1100 );

                    var fresh = [ hash( "four", "SHA-256" ), hash( "five", "SHA-256" ) ];
                    storage.replaceRecoveryCodes( userId, fresh, 1200 );

                    expect( storage.getUser( userId ).recoveryCodesRemaining ).toBe( 2 );
                    expect( storage.consumeRecoveryCode( userId, hashes[ 2 ], 1300 ) ).toBeFalse( "an old code" );
                    expect( storage.consumeRecoveryCode( userId, fresh[ 1 ], 1300 ) ).toBeTrue();
                } );

                it( "are all removed by an empty set", function() {
                    storage.replaceRecoveryCodes( userId, hashes, 1000 );
                    storage.replaceRecoveryCodes( userId, [], 1200 );

                    expect( storage.getUser( userId ).recoveryCodesRemaining ).toBe( 0 );
                    expect( storage.consumeRecoveryCode( userId, hashes[ 1 ], 1300 ) ).toBeFalse();
                } );

            } );

            describe( "deleteUser()", function() {

                it( "removes everything for that user and nobody else", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );
                    storage.confirmMethod( userId, "totp", 55, 1010 );
                    storage.replaceRecoveryCodes( userId, [ hash( "one", "SHA-256" ) ], 1000 );
                    storage.registerAttempt( userId, 5, 2000, 2900 );
                    storage.savePendingMethod( other, "totp", "secret", "label001", 1000 );

                    storage.deleteUser( userId );
                    storage.deleteUser( userId );

                    expect( storage.getUser( userId ) ).toBeEmpty();
                    expect( storage.getUser( other ) ).notToBeEmpty();

                    // Nothing left over to come back when the user enrols again.
                    storage.savePendingMethod( userId, "totp", "new-secret", "label001", 3000 );

                    var record = storage.getUser( userId );

                    expect( record.failedCount ).toBe( 0 );
                    expect( record.recoveryCodesRemaining ).toBe( 0 );
                    expect( record.methods.totp.confirmedAt ).toBe( 0 );
                    expect( record.methods.totp.lastStep ).toBe( 0 );
                } );

            } );

            describe( "moving secrets to another key", function() {

                beforeEach( function() {
                    // Labels nobody else uses, so rows left by other specs cannot be counted.
                    oldLabel = left( lCase( replace( createUUID(), "-", "", "all" ) ), 8 );
                    newLabel = left( lCase( replace( createUUID(), "-", "", "all" ) ), 8 );
                    storage.savePendingMethod( userId, "totp", "secret-one", oldLabel, 1000 );
                    storage.savePendingMethod( other, "totp", "secret-two", oldLabel, 1000 );
                } );

                it( "counts secrets by key label", function() {
                    var counts = storage.countSecretsByKey();

                    expect( counts ).toHaveKey( oldLabel );
                    expect( counts[ oldLabel ] ).toBe( 2 );
                    expect( counts ).notToHaveKey( newLabel );
                } );

                it( "lists the secrets under one key, up to the maximum asked for", function() {
                    var all = storage.getSecretsByKey( oldLabel, 100 );

                    expect( all.len() ).toBe( 2 );
                    expect( all[ 1 ] ).toHaveKey( "userId" );
                    expect( all[ 1 ] ).toHaveKey( "methodId" );
                    expect( all[ 1 ] ).toHaveKey( "secret" );
                    expect( all[ 1 ].keyLabel ).toBe( oldLabel );
                    expect( storage.getSecretsByKey( oldLabel, 1 ).len() ).toBe( 1 );
                    expect( storage.getSecretsByKey( newLabel, 100 ) ).toBeEmpty();
                } );

                it( "replaces a secret only when the stored value is the one that was read", function() {
                    expect( storage.updateSecret( userId, "totp", "not-what-is-stored", "moved", newLabel ) ).toBeFalse();
                    expect( storage.getUser( userId ).methods.totp.secret ).toBe( "secret-one" );

                    expect( storage.updateSecret( userId, "totp", "secret-one", "moved", newLabel ) ).toBeTrue();
                    expect( storage.updateSecret( userId, "totp", "secret-one", "moved-again", newLabel ) ).toBeFalse();

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.secret ).toBe( "moved" );
                    expect( method.keyLabel ).toBe( newLabel );
                    expect( storage.countSecretsByKey()[ oldLabel ] ).toBe( 1 );
                    expect( storage.countSecretsByKey()[ newLabel ] ).toBe( 1 );
                } );

                it( "keeps the confirmation and the last step when a secret is moved", function() {
                    storage.confirmMethod( userId, "totp", 55, 1010 );
                    storage.updateSecret( userId, "totp", "secret-one", "moved", newLabel );

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.confirmedAt ).toBe( 1010 );
                    expect( method.lastStep ).toBe( 55 );
                } );

            } );

        } );

    }

}
