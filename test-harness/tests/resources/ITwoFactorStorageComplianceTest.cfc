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

                    // The record itself may stay (it keeps the send count), but holds nothing else.
                    var deleted = storage.getUser( userId );
                    if ( !deleted.isEmpty() ) {
                        expect( deleted.methods ).toBeEmpty();
                        expect( deleted.recoveryCodesRemaining ).toBe( 0 );
                        expect( deleted.failedCount ).toBe( 0 );
                        expect( deleted.lockedUntil ).toBe( 0 );
                    }
                    expect( storage.consumeRecoveryCode( userId, hash( "one", "SHA-256" ), 3000 ) ).toBeFalse();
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

            describe( "sent methods (email and SMS)", function() {

                it( "keep their destination, and have no secret", function() {
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );

                    var method = storage.getUser( userId ).methods.sms;

                    expect( method.destination ).toBe( "+14155550142" );
                    expect( method.secret ).toBe( "" );
                    expect( method.keyLabel ).toBe( "" );
                    expect( method.confirmedAt ).toBe( 0 );
                } );

                it( "give an authenticator an empty destination", function() {
                    storage.savePendingMethod( userId, "totp", "secret", "label001", 1000 );

                    expect( storage.getUser( userId ).methods.totp.destination ).toBe( "" );
                } );

                it( "never hand out the code or its expiry", function() {
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );
                    storage.saveCode( userId, "sms", hash( "123456", "SHA-256" ), 1600 );

                    var method = storage.getUser( userId ).methods.sms;

                    expect( method ).notToHaveKey( "codeHash" );
                    expect( method ).notToHaveKey( "codeExpiresAt" );
                    expect( serializeJSON( storage.getUser( userId ) ) ).notToInclude( hash( "123456", "SHA-256" ) );
                } );

                it( "are not counted or listed as secrets under any key", function() {
                    var label = left( lCase( replace( createUUID(), "-", "", "all" ) ), 8 );
                    storage.savePendingMethod( userId, "totp", "secret", label, 1000 );
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );
                    storage.savePendingMethod( other, "email", "", "", 1000, "someone@example.com" );

                    var counts = storage.countSecretsByKey();

                    expect( counts[ label ] ).toBe( 1 );
                    expect( counts ).notToHaveKey( "" );
                    expect( storage.getSecretsByKey( "", 100 ) ).toBeEmpty();
                    expect( storage.getSecretsByKey( label, 100 ).len() ).toBe( 1 );
                } );

            } );

            describe( "saveCode() and consumeCode()", function() {

                beforeEach( function() {
                    codeA = hash( "111111", "SHA-256" );
                    codeB = hash( "222222", "SHA-256" );
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );
                } );

                it( "use a pending method's code once, at set-up", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeCode( userId, "sms", codeA, 1100, true ) ).toBeFalse( "a pending method's code must not pass as confirmed" );
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeTrue();
                    expect( storage.consumeCode( userId, "sms", codeA, 1101, false ) ).toBeFalse( "A code accepted twice is not single use." );
                } );

                it( "use a confirmed method's code once, at login", function() {
                    storage.confirmMethod( userId, "sms", 0, 1010 );
                    storage.saveCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeFalse( "a confirmed method's code must not pass as pending" );
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, true ) ).toBeTrue();
                    expect( storage.consumeCode( userId, "sms", codeA, 1101, true ) ).toBeFalse();
                } );

                it( "refuse a wrong code and keep the right one", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeCode( userId, "sms", codeB, 1100, false ) ).toBeFalse();
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeTrue();
                } );

                it( "refuse a code once it has expired", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeCode( userId, "sms", codeA, 1600, false ) ).toBeFalse( "at the expiry time" );
                    expect( storage.consumeCode( userId, "sms", codeA, 1599, false ) ).toBeTrue();
                } );

                it( "cancel the old code when a new one is saved", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.saveCode( userId, "sms", codeB, 1700 );

                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeFalse();
                    expect( storage.consumeCode( userId, "sms", codeB, 1100, false ) ).toBeTrue();
                } );

                it( "refuse a code for another user, another method, or when nothing was sent", function() {
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeFalse( "nothing sent" );

                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingMethod( userId, "email", "", "", 1000, "someone@example.com" );

                    expect( storage.consumeCode( other, "sms", codeA, 1100, false ) ).toBeFalse();
                    expect( storage.consumeCode( userId, "email", codeA, 1100, false ) ).toBeFalse();
                    expect( storage.consumeCode( userId, "totp", codeA, 1100, false ) ).toBeFalse();
                } );

                it( "forget a code when set-up is started again, even for the same destination", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingMethod( userId, "sms", "", "", 1050, "+447700900123" );

                    expect( storage.consumeCode( userId, "sms", codeA, 1100, false ) ).toBeFalse( "A code sent to the old number must not confirm the new one." );
                    expect( storage.getUser( userId ).methods.sms.destination ).toBe( "+447700900123" );
                } );

                it( "never change a confirmed method's destination", function() {
                    storage.confirmMethod( userId, "sms", 0, 1010 );
                    storage.savePendingMethod( userId, "sms", "", "", 1050, "+447700900123" );

                    expect( storage.getUser( userId ).methods.sms.destination ).toBe( "+14155550142" );
                } );

            } );

            describe( "registerSend()", function() {

                beforeEach( function() {
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );
                } );

                it( "refuses a user with no record", function() {
                    expect( storage.registerSend( other, 3, 5000, 1400 ) ).toBeFalse();
                    expect( storage.getUser( other ) ).toBeEmpty();
                } );

                it( "allows the maximum in one window, then refuses", function() {
                    expect( storage.registerSend( userId, 3, 5000, 1400 ) ).toBeTrue( "send 1" );
                    expect( storage.registerSend( userId, 3, 5010, 1410 ) ).toBeTrue( "send 2" );
                    expect( storage.registerSend( userId, 3, 5020, 1420 ) ).toBeTrue( "send 3" );
                    expect( storage.registerSend( userId, 3, 5030, 1430 ) ).toBeFalse( "Without a send cap, anyone with the password can send unlimited messages." );
                    expect( storage.registerSend( userId, 3, 8599, 4999 ) ).toBeFalse( "still inside the window" );
                } );

                it( "starts a new window once the old one has passed", function() {
                    for ( var i = 1; i <= 3; i++ ) {
                        storage.registerSend( userId, 3, 5000, 1400 );
                    }

                    // The window began at 5000; a cutoff of 5000 or later means it is over.
                    expect( storage.registerSend( userId, 3, 8600, 5000 ) ).toBeTrue();
                    expect( storage.registerSend( userId, 3, 8601, 5001 ) ).toBeTrue();
                    expect( storage.registerSend( userId, 3, 8602, 5002 ) ).toBeTrue();
                    expect( storage.registerSend( userId, 3, 8603, 5003 ) ).toBeFalse();
                } );

                it( "keeps the count when the user's data is deleted", function() {
                    for ( var i = 1; i <= 3; i++ ) {
                        storage.registerSend( userId, 3, 5000, 1400 );
                    }

                    storage.deleteUser( userId );
                    storage.savePendingMethod( userId, "sms", "", "", 5100, "+14155550142" );

                    expect( storage.registerSend( userId, 3, 5200, 1600 ) ).toBeFalse( "Turning a method off and on must not reset the send limit." );
                } );

                it( "keeps each user's count apart", function() {
                    storage.savePendingMethod( other, "sms", "", "", 1000, "+14155550143" );
                    storage.registerSend( userId, 1, 5000, 1400 );

                    expect( storage.registerSend( userId, 1, 5001, 1401 ) ).toBeFalse();
                    expect( storage.registerSend( other, 1, 5001, 1401 ) ).toBeTrue();
                } );

            } );

            describe( "replacing a confirmed method", function() {

                beforeEach( function() {
                    codeA = hash( "111111", "SHA-256" );
                    codeB = hash( "222222", "SHA-256" );
                    storage.savePendingMethod( userId, "sms", "", "", 1000, "+14155550142" );
                    storage.confirmMethod( userId, "sms", 0, 1010 );
                    storage.savePendingMethod( userId, "totp", "old-secret", "label001", 1000 );
                    storage.confirmMethod( userId, "totp", 40, 1010 );
                } );

                it( "returns empty pending fields when nothing is being replaced", function() {
                    var method = storage.getUser( userId ).methods.sms;

                    expect( method.pendingSecret ).toBe( "" );
                    expect( method.pendingKeyLabel ).toBe( "" );
                    expect( method.pendingDestination ).toBe( "" );
                } );

                it( "keeps the confirmed values working while a replacement waits", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.savePendingReplacement( userId, "totp", "new-secret", "label002", "" );

                    var record = storage.getUser( userId );

                    expect( record.methods.sms.destination ).toBe( "+14155550142" );
                    expect( record.methods.sms.pendingDestination ).toBe( "+447700900123" );
                    expect( record.methods.totp.secret ).toBe( "old-secret" );
                    expect( record.methods.totp.keyLabel ).toBe( "label001" );
                    expect( record.methods.totp.lastStep ).toBe( 40 );
                    expect( record.methods.totp.pendingSecret ).toBe( "new-secret" );
                    expect( record.methods.totp.pendingKeyLabel ).toBe( "label002" );
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, true ) ).toBeTrue( "The old number's login code must still work." );
                } );

                it( "does nothing for a pending or missing method", function() {
                    storage.savePendingMethod( userId, "email", "", "", 1000, "old@example.com" );
                    storage.savePendingReplacement( userId, "email", "", "", "new@example.com" );
                    storage.saveReplacementCode( userId, "email", codeA, 1600 );
                    storage.savePendingReplacement( other, "sms", "", "", "+447700900123" );

                    expect( storage.getUser( userId ).methods.email.pendingDestination ).toBe( "" );
                    expect( storage.consumeReplacementCode( userId, "email", codeA, 1100 ) ).toBeFalse( "A pending method has nothing to replace." );
                    expect( storage.getUser( other ) ).toBeEmpty();
                } );

                it( "swaps in the new destination once, with the code sent to it", function() {
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1100 ) ).toBeTrue();
                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1101 ) ).toBeFalse( "A replacement code accepted twice is not single use." );

                    var method = storage.getUser( userId ).methods.sms;

                    expect( method.destination ).toBe( "+447700900123" );
                    expect( method.pendingDestination ).toBe( "" );
                    expect( method.confirmedAt ).toBe( 1010 );
                } );

                it( "refuse a wrong, expired or cancelled replacement code", function() {
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeA, 1600 );

                    expect( storage.consumeReplacementCode( userId, "sms", codeB, 1100 ) ).toBeFalse( "wrong code" );
                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1600 ) ).toBeFalse( "at the expiry time" );

                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900456" );

                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1100 ) ).toBeFalse( "A code sent to an earlier number must not confirm a later one." );
                    expect( storage.getUser( userId ).methods.sms.destination ).toBe( "+14155550142" );
                } );

                it( "keep the replacement code and the login code apart", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeB, 1600 );

                    expect( storage.consumeCode( userId, "sms", codeB, 1100, true ) ).toBeFalse( "A code sent to the new number must never log in on the old one." );
                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1100 ) ).toBeFalse( "A login code must not confirm a new number." );
                } );

                it( "clear the old number's login code when the new number is swapped in", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeB, 1600 );
                    storage.consumeReplacementCode( userId, "sms", codeB, 1100 );

                    expect( storage.consumeCode( userId, "sms", codeA, 1100, true ) ).toBeFalse( "A code sent to the old number must stop working." );
                } );

                it( "swaps in the new secret once, only when it is the one that was read", function() {
                    storage.savePendingReplacement( userId, "totp", "new-secret", "label002", "" );

                    expect( storage.confirmReplacementSecret( userId, "totp", "stale-secret", 60 ) ).toBeFalse();
                    expect( storage.getUser( userId ).methods.totp.secret ).toBe( "old-secret" );

                    expect( storage.confirmReplacementSecret( userId, "totp", "new-secret", 60 ) ).toBeTrue();
                    expect( storage.confirmReplacementSecret( userId, "totp", "new-secret", 61 ) ).toBeFalse();

                    var method = storage.getUser( userId ).methods.totp;

                    expect( method.secret ).toBe( "new-secret" );
                    expect( method.keyLabel ).toBe( "label002" );
                    expect( method.lastStep ).toBe( 60 );
                    expect( method.confirmedAt ).toBe( 1010 );
                    expect( method.pendingSecret ).toBe( "" );
                    expect( method.pendingKeyLabel ).toBe( "" );
                } );

                it( "never hand out the replacement code", function() {
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeA, 1600 );

                    var method = storage.getUser( userId ).methods.sms;

                    expect( method ).notToHaveKey( "pendingCodeHash" );
                    expect( method ).notToHaveKey( "pendingCodeExpiresAt" );
                    expect( serializeJSON( storage.getUser( userId ) ) ).notToInclude( codeA );
                } );

                it( "are removed with the method or the user", function() {
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeA, 1600 );
                    storage.deleteMethod( userId, "sms" );
                    storage.savePendingMethod( userId, "sms", "", "", 2000, "+14155550142" );
                    storage.confirmMethod( userId, "sms", 0, 2010 );

                    expect( storage.getUser( userId ).methods.sms.pendingDestination ).toBe( "" );
                    expect( storage.consumeReplacementCode( userId, "sms", codeA, 1100 ) ).toBeFalse();

                    storage.savePendingReplacement( userId, "totp", "new-secret", "label002", "" );
                    storage.deleteUser( userId );
                    storage.savePendingMethod( userId, "totp", "fresh", "label001", 3000 );
                    storage.confirmMethod( userId, "totp", 70, 3010 );

                    expect( storage.confirmReplacementSecret( userId, "totp", "new-secret", 80 ) ).toBeFalse();
                } );

                it( "clearPendingReplacement() abandons a replacement and keeps the confirmed method working", function() {
                    storage.saveCode( userId, "sms", codeA, 1600 );
                    storage.savePendingReplacement( userId, "sms", "", "", "+447700900123" );
                    storage.saveReplacementCode( userId, "sms", codeB, 1600 );
                    storage.savePendingReplacement( userId, "totp", "new-secret", "label002", "" );

                    storage.clearPendingReplacement( userId, "sms" );
                    storage.clearPendingReplacement( userId, "totp" );

                    var record = storage.getUser( userId );

                    expect( record.methods.sms.pendingDestination ).toBe( "" );
                    expect( record.methods.sms.destination ).toBe( "+14155550142" );
                    expect( record.methods.sms.confirmedAt ).toBe( 1010 );
                    expect( record.methods.totp.pendingSecret ).toBe( "" );
                    expect( record.methods.totp.pendingKeyLabel ).toBe( "" );
                    expect( record.methods.totp.secret ).toBe( "old-secret" );
                    expect( record.methods.totp.keyLabel ).toBe( "label001" );
                    expect( record.methods.totp.lastStep ).toBe( 40 );
                    expect( storage.consumeReplacementCode( userId, "sms", codeB, 1100 ) ).toBeFalse( "A cancelled replacement's code must not swap anything in." );
                    expect( storage.confirmReplacementSecret( userId, "totp", "new-secret", 60 ) ).toBeFalse( "A cancelled secret must not swap in." );
                    expect( storage.consumeCode( userId, "sms", codeA, 1100, true ) ).toBeTrue( "The old number's login code must still work." );
                } );

                it( "clearPendingReplacement() does nothing when nothing is pending or the method is missing", function() {
                    storage.clearPendingReplacement( userId, "sms" );
                    storage.clearPendingReplacement( userId, "email" );
                    storage.clearPendingReplacement( other, "sms" );

                    expect( storage.getUser( userId ).methods.sms.destination ).toBe( "+14155550142" );
                    expect( storage.getUser( userId ).methods ).notToHaveKey( "email" );
                    expect( storage.getUser( other ) ).toBeEmpty();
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
