/**
 * TwoFactorService
 *
 * Everything a host's account screens need to turn two-factor on and off, and the checks
 * behind the login step. It knows nothing about the `login` module, so it can be used
 * without it (for example from an API).
 *
 * Words used here:
 *
 *  - A "real" method proves the user has something: today only "totp" (an authenticator
 *    app). Recovery codes are the fallback and never count as a real method.
 *  - A method is "pending" after beginEnrolment() and "confirmed" after the user has typed
 *    one correct code. Only a confirmed method is asked for at login.
 *  - A user is "enrolled" when they have at least one confirmed real method.
 *
 * `user` is always the host's own user object. The service only calls `getId()` on it, and
 * `getUsername()` when beginEnrolment() is not given an account name.
 */
component singleton accessors="true" {

    property name="settings"           inject="coldbox:moduleSettings:loginTwoFactor";
    property name="wirebox"            inject="wirebox";
    property name="interceptorService" inject="coldbox:interceptorService";
    property name="totp"               inject="Totp@loginTwoFactor";
    property name="recoveryCodes"      inject="RecoveryCodes@loginTwoFactor";
    property name="cipher"             inject="SecretCipher@loginTwoFactor";
    property name="log"                inject="logbox:logger:{this}";

    /**
     * The storage in use. Empty until first needed, then looked up from the `storage`
     * setting. Call setStorage() to supply one directly.
     */
    property name="storage";

    variables.REAL_METHODS = [ "totp" ];

    /**
     * getStatus
     *
     * Returns what a "Security" screen needs to show:
     *
     * {
     *     enabled                : true when the user must enter a code at login,
     *     methods                : { totp : { confirmed, pending } },
     *     recoveryCodesRemaining : unused recovery codes,
     *     locked                 : true while the user is locked out after wrong codes,
     *     lockedUntil            : when the lock ends, in seconds since 1970 (0 = not locked)
     * }
     *
     * @user The host's user object.
     */
    struct function getStatus( required any user ) {
        var record = getStorageInstance().getUser( idOf( arguments.user ) );
        var now    = getEpochSeconds();
        var status = {
            "enabled"                : false,
            "methods"                : {},
            "recoveryCodesRemaining" : 0,
            "locked"                 : false,
            "lockedUntil"            : 0
        };

        for ( var methodId in variables.REAL_METHODS ) {
            status.methods[ methodId ] = { "confirmed" : false, "pending" : false };
        }

        if ( record.isEmpty() ) {
            return status;
        }

        for ( var methodId in variables.REAL_METHODS ) {
            if ( record.methods.keyExists( methodId ) ) {
                status.methods[ methodId ].confirmed = record.methods[ methodId ].confirmedAt > 0;
                status.methods[ methodId ].pending   = record.methods[ methodId ].confirmedAt == 0;
            }
        }

        status.enabled = isEnrolled( record );
        if ( status.enabled ) {
            status.recoveryCodesRemaining = record.recoveryCodesRemaining;
            status.locked                 = record.lockedUntil > now;
            status.lockedUntil            = status.locked ? record.lockedUntil : 0;
        }

        return status;
    }

    /**
     * canEnrol
     *
     * Returns true when beginEnrolment() could set this method up right now: the method is
     * one this module offers, it is switched on in settings and, for "totp", the
     * encryptionKey setting holds a usable key. Use it to decide whether to offer set-up,
     * and before requiring anyone to enrol: a host that forces enrolment while this is false
     * leaves users on a screen they cannot finish.
     *
     * It never throws and never reads the storage.
     *
     * @methodId The method to check. Only "totp" today.
     */
    boolean function canEnrol( required string methodId ) {
        if ( !variables.REAL_METHODS.findNoCase( arguments.methodId ) ) {
            return false;
        }
        if ( !variables.settings.methods.keyExists( arguments.methodId ) || !variables.settings.methods[ arguments.methodId ] ) {
            return false;
        }
        return variables.cipher.isReady();
    }

    /**
     * beginEnrolment
     *
     * Starts setting up a method. For "totp" it creates a new secret and returns
     * `{ methodId, secret, otpAuthUri }`. Show `otpAuthUri` as a QR code and `secret` as text
     * for people who cannot scan, then ask for a code and call confirmEnrolment().
     *
     * Nothing changes at login until confirmEnrolment() succeeds. Calling this again
     * replaces the unfinished attempt with a new secret.
     *
     * Throws:
     *  - `loginTwoFactor.UnknownMethod`        the method id is not one this module offers
     *  - `loginTwoFactor.MethodDisabled`       the method is switched off in settings
     *  - `loginTwoFactor.AlreadyEnrolled`      the method is already confirmed; call disableMethod() first
     *  - `loginTwoFactor.EncryptionKeyProblem` the encryptionKey setting is missing or wrong
     *  - `loginTwoFactor.InvalidUser`          the user has no usable id
     *
     * @user        The host's user object.
     * @methodId    The method to set up. Only "totp" today.
     * @accountName What the authenticator app shows for the account. Empty uses `user.getUsername()`.
     */
    struct function beginEnrolment( required any user, required string methodId, string accountName = "" ) {
        requireRealMethod( arguments.methodId );

        if ( !variables.settings.methods.keyExists( arguments.methodId ) || !variables.settings.methods[ arguments.methodId ] ) {
            throw( type = "loginTwoFactor.MethodDisabled", message = "The [#arguments.methodId#] method is switched off in the loginTwoFactor settings." );
        }

        var userId = requireId( arguments.user );

        if ( !variables.cipher.isReady() ) {
            variables.log.error( "loginTwoFactor: nobody can set up an authenticator app because the encryptionKey setting is missing or invalid. Create a key with generateSecretKey( ""AES"", 256 )." );
            throw( type = "loginTwoFactor.EncryptionKeyProblem", message = "Two-factor set-up is unavailable: the encryption key is missing or invalid." );
        }

        var record = getStorageInstance().getUser( userId );
        if ( !record.isEmpty() && record.methods.keyExists( arguments.methodId ) && record.methods[ arguments.methodId ].confirmedAt > 0 ) {
            throw( type = "loginTwoFactor.AlreadyEnrolled", message = "The [#arguments.methodId#] method is already set up for this user. Disable it before setting it up again." );
        }

        var secret    = variables.totp.generateSecret();
        var encrypted = variables.cipher.encrypt( secret );

        getStorageInstance().savePendingMethod( userId, arguments.methodId, encrypted.secret, encrypted.keyLabel, getEpochSeconds() );

        return {
            "methodId"   : arguments.methodId,
            "secret"     : secret,
            "otpAuthUri" : variables.totp.buildOtpAuthUri(
                secret,
                len( arguments.accountName ) ? arguments.accountName : arguments.user.getUsername(),
                variables.settings.issuer
            )
        };
    }

    /**
     * confirmEnrolment
     *
     * Finishes setting up a method once the user has typed a correct code from their app.
     * Returns `{ confirmed, recoveryCodes }`.
     *
     * `confirmed` is false when the code is wrong or there is nothing to confirm; the user
     * can try again. When this is the user's first real method, `recoveryCodes` holds their
     * new recovery codes. SHOW THEM NOW: they are not stored in readable form and cannot be
     * fetched again (only replaced, with regenerateRecoveryCodes()).
     *
     * The first time a user becomes enrolled, `onTwoFactorEnrolled` is announced with
     * `{ user, userId, methodId }`. Listen for it to delete the user's remember-me tokens:
     * a remember-me cookie issued before enrolment would otherwise skip the code.
     *
     * @user     The host's user object.
     * @methodId The method being set up.
     * @code     The code the user typed.
     */
    struct function confirmEnrolment( required any user, required string methodId, required string code ) {
        requireRealMethod( arguments.methodId );

        var result  = { "confirmed" : false, "recoveryCodes" : [] };
        var userId  = requireId( arguments.user );
        var storage = getStorageInstance();
        var record  = storage.getUser( userId );
        var now     = getEpochSeconds();

        if ( record.isEmpty() || !record.methods.keyExists( arguments.methodId ) || record.methods[ arguments.methodId ].confirmedAt > 0 ) {
            return result;
        }

        var method = record.methods[ arguments.methodId ];
        var step   = variables.totp.matchStep( variables.cipher.decrypt( method.secret, method.keyLabel ), cleanCode( arguments.code ), now );
        if ( step == 0 ) {
            return result;
        }

        var wasEnrolled = isEnrolled( record );

        // The step is recorded so the code that confirmed set-up cannot also be used to log in.
        if ( !storage.confirmMethod( userId, arguments.methodId, step, now ) ) {
            return result;
        }
        result.confirmed = true;

        if ( !wasEnrolled ) {
            // A fresh start: no lock or failure count left over from an earlier enrolment.
            storage.clearFailures( userId );

            if ( variables.settings.methods.recovery ) {
                result.recoveryCodes = variables.recoveryCodes.generate();
                storage.replaceRecoveryCodes( userId, hashAll( result.recoveryCodes ), now );
            }

            announceEnrolled( arguments.user, userId, arguments.methodId );
        }

        return result;
    }

    /**
     * disableMethod
     *
     * Turns one method off for a user. Disabling the last real method removes everything
     * stored for the user, recovery codes included, and they log in with a password alone.
     * "recovery" deletes the user's recovery codes and leaves the rest.
     *
     * @user     The host's user object.
     * @methodId The method to remove: "totp" or "recovery".
     */
    void function disableMethod( required any user, required string methodId ) {
        var userId  = idOf( arguments.user );
        var storage = getStorageInstance();

        if ( !len( userId ) ) {
            return;
        }

        if ( arguments.methodId == "recovery" ) {
            storage.replaceRecoveryCodes( userId, [], getEpochSeconds() );
            return;
        }

        requireRealMethod( arguments.methodId );
        storage.deleteMethod( userId, arguments.methodId );

        var record = storage.getUser( userId );
        if ( !record.isEmpty() && !isEnrolled( record ) ) {
            storage.deleteUser( userId );
        }
    }

    /**
     * regenerateRecoveryCodes
     *
     * Replaces the user's recovery codes and returns the new ones. The old codes stop
     * working. Show the new codes now; they cannot be fetched again.
     *
     * Throws:
     *  - `loginTwoFactor.MethodDisabled` the `methods.recovery` setting is off
     *  - `loginTwoFactor.NotEnrolled`    the user has no confirmed method; recovery codes
     *                                    are only a fallback for one
     *  - `loginTwoFactor.InvalidUser`    the user has no usable id
     *
     * @user The host's user object.
     */
    array function regenerateRecoveryCodes( required any user ) {
        if ( !variables.settings.methods.recovery ) {
            throw( type = "loginTwoFactor.MethodDisabled", message = "Recovery codes are switched off in the loginTwoFactor settings." );
        }

        var userId  = requireId( arguments.user );
        var storage = getStorageInstance();

        if ( !isEnrolled( storage.getUser( userId ) ) ) {
            throw( type = "loginTwoFactor.NotEnrolled", message = "This user has not set up two-factor authentication." );
        }

        var codes = variables.recoveryCodes.generate();
        storage.replaceRecoveryCodes( userId, hashAll( codes ), getEpochSeconds() );
        return codes;
    }

    /**
     * resetUser
     *
     * Removes all two-factor data for a user: methods, recovery codes and any lock. For an
     * administrator helping someone who has lost both their phone and their recovery codes.
     * The user then logs in with a password alone until they enrol again.
     *
     * @user The host's user object.
     */
    void function resetUser( required any user ) {
        var userId = idOf( arguments.user );
        if ( len( userId ) ) {
            getStorageInstance().deleteUser( userId );
        }
    }

    /**
     * getActiveMethodIds
     *
     * Returns the ids of the methods this user can use at login, best first, with
     * "recovery" always last. An empty array means the user has not enrolled.
     *
     * A method switched off in settings is still returned for a user who confirmed it:
     * the setting stops new set-ups, it never removes someone's second step.
     *
     * @user The host's user object.
     */
    array function getActiveMethodIds( required any user ) {
        var userId = idOf( arguments.user );
        if ( !len( userId ) ) {
            return [];
        }

        var record = getStorageInstance().getUser( userId );
        var ids    = [];

        if ( record.isEmpty() ) {
            return ids;
        }

        for ( var methodId in variables.REAL_METHODS ) {
            if ( record.methods.keyExists( methodId ) && record.methods[ methodId ].confirmedAt > 0 ) {
                ids.append( methodId );
            }
        }

        if ( ids.len() && record.recoveryCodesRemaining > 0 ) {
            ids.append( "recovery" );
        }

        return ids;
    }

    /**
     * verifyCode
     *
     * Checks a code at login. Returns true only when the code is right for this user and
     * method, has not been used before, and the user is not locked out.
     *
     * Every call for an enrolled user counts as an attempt BEFORE the code is checked, so a
     * burst of guesses sent at the same moment cannot get past the lockout. A correct code
     * clears the count. After `lockout.maxFailures` attempts without a correct code the user
     * is locked for `lockout.minutes`, and while locked even a correct code is refused.
     *
     * Throws only when the code cannot be checked at all: the storage failed, or the stored
     * secret cannot be decrypted with any configured key. The caller must then refuse the
     * login. Nothing is counted against the user in that case.
     *
     * @user     The host's user object.
     * @methodId The method the code is for: "totp" or "recovery".
     * @code     The submitted code.
     */
    boolean function verifyCode( required any user, required string methodId, required string code ) {
        var userId  = idOf( arguments.user );
        var storage = getStorageInstance();

        if ( !len( userId ) ) {
            return false;
        }

        var record = storage.getUser( userId );
        if ( !isEnrolled( record ) ) {
            return false;
        }

        var now      = getEpochSeconds();
        var isTotp   = arguments.methodId == "totp" && record.methods.keyExists( "totp" ) && record.methods.totp.confirmedAt > 0;
        var secret   = "";

        // Decrypt before counting the attempt. A missing key is our fault, not a wrong
        // guess, so it must throw without moving the user toward a lockout.
        if ( isTotp ) {
            secret = variables.cipher.decrypt( record.methods.totp.secret, record.methods.totp.keyLabel );
        }

        if ( !storage.registerAttempt( userId, variables.settings.lockout.maxFailures, now, now + ( variables.settings.lockout.minutes * 60 ) ) ) {
            return false;
        }

        var accepted = false;

        if ( isTotp ) {
            var step = variables.totp.matchStep( secret, cleanCode( arguments.code ), now );
            // advanceStep() fails when this step was already used: the code works once.
            accepted = step > 0 && storage.advanceStep( userId, "totp", step );
        } else if ( arguments.methodId == "recovery" ) {
            accepted = storage.consumeRecoveryCode( userId, variables.recoveryCodes.toHash( arguments.code ), now );
        }

        if ( !accepted ) {
            return false;
        }

        storage.clearFailures( userId );

        if ( isTotp && record.methods.totp.keyLabel != variables.cipher.getCurrentLabel() ) {
            moveToCurrentKey( userId, "totp", record.methods.totp.secret, secret );
        }

        return true;
    }

    /**
     * reencryptAll
     *
     * Moves every secret that is still encrypted with an older key to the current key.
     * Run it after changing `encryptionKey` (with the old key added to
     * `previousEncryptionKeys`). Returns `{ moved, failed }`. `failed` counts secrets that
     * could not be read; they are left as they were.
     *
     * When countSecretsByKey() shows nothing left under an old key, remove that key from
     * `previousEncryptionKeys`.
     *
     * Throws `loginTwoFactor.EncryptionKeyProblem` when there is no usable current key.
     */
    struct function reencryptAll() {
        if ( !variables.cipher.isReady() ) {
            throw( type = "loginTwoFactor.EncryptionKeyProblem", message = "The encryptionKey setting is missing or invalid." );
        }

        var storage = getStorageInstance();
        var moved   = 0;
        var failed  = {};

        for ( var label in variables.cipher.getPreviousLabels() ) {
            while ( true ) {
                var rows         = storage.getSecretsByKey( label, 100 );
                var movedInBatch = 0;

                for ( var row in rows ) {
                    try {
                        var encrypted = variables.cipher.encrypt( variables.cipher.decrypt( row.secret, row.keyLabel ) );
                        if ( storage.updateSecret( row.userId, row.methodId, row.secret, encrypted.secret, encrypted.keyLabel ) ) {
                            moved++;
                            movedInBatch++;
                        }
                    } catch ( any e ) {
                        failed[ row.userId & "|" & row.methodId ] = true;
                        variables.log.error( "loginTwoFactor: reencryptAll() could not move the [#row.methodId#] secret of user [#row.userId#]: #e.message#" );
                    }
                }

                // Stop when a pass moved nothing, or rows that cannot be read would be
                // fetched again for ever.
                if ( movedInBatch == 0 ) {
                    break;
                }
            }
        }

        return { "moved" : moved, "failed" : failed.count() };
    }

    /**
     * countSecretsByKey
     *
     * Shows how many stored secrets each encryption key still protects, as an array of
     * `{ keyLabel, count, status }`. `status` is:
     *
     *  - "current"  the key in `encryptionKey`
     *  - "previous" a key in `previousEncryptionKeys`; safe to remove once it is no longer listed here
     *  - "unknown"  no configured key matches; those users cannot log in until the key is put back
     */
    array function countSecretsByKey() {
        var counts = getStorageInstance().countSecretsByKey();
        var result = [];

        for ( var label in counts ) {
            var status = "unknown";
            if ( label == variables.cipher.getCurrentLabel() ) {
                status = "current";
            } else if ( variables.cipher.hasKey( label ) ) {
                status = "previous";
            }
            result.append( { "keyLabel" : label, "count" : counts[ label ], "status" : status } );
        }

        return result;
    }

    /**
     * getEpochSeconds
     *
     * The current time in whole seconds since 1970-01-01 UTC. Every time the service uses
     * comes from here, so a spec can fix the clock by replacing this one method.
     */
    numeric function getEpochSeconds() {
        return int( createObject( "java", "java.lang.System" ).currentTimeMillis() / 1000 );
    }

    /**
     * idOf
     *
     * Turns a user object into the string the storage is keyed by. This is the ONLY place
     * that does so: if two places wrote an id differently, a lookup would miss and the user
     * would look as if they had no two-factor at all.
     *
     * A whole number stays a whole number ("42", never "42.0"). Returns "" when the user
     * has no usable id.
     *
     * @user The host's user object.
     */
    string function idOf( required any user ) {
        var id = arguments.user.getId();

        if ( isNull( id ) || !isSimpleValue( id ) ) {
            return "";
        }

        var text = trim( toString( id ) );

        if ( reFind( "^-?[0-9]+\.0+$", text ) ) {
            text = listFirst( text, "." );
        }

        return len( text ) <= 100 ? text : "";
    }

    /**
     * getStorageInstance
     *
     * Returns the storage, looking it up from the `storage` setting the first time.
     */
    any function getStorageInstance() {
        if ( isNull( variables.storage ) || isSimpleValue( variables.storage ) ) {
            variables.storage = variables.wirebox.getInstance( variables.settings.storage );
        }
        return variables.storage;
    }

    /**
     * isEnrolled
     *
     * True when the stored record has at least one confirmed real method.
     *
     * @record What storage.getUser() returned.
     */
    private boolean function isEnrolled( required struct record ) {
        if ( arguments.record.isEmpty() ) {
            return false;
        }
        for ( var methodId in variables.REAL_METHODS ) {
            if ( arguments.record.methods.keyExists( methodId ) && arguments.record.methods[ methodId ].confirmedAt > 0 ) {
                return true;
            }
        }
        return false;
    }

    /**
     * requireRealMethod
     *
     * Throws `loginTwoFactor.UnknownMethod` unless the id is a method that can be set up.
     *
     * @methodId The method id.
     */
    private void function requireRealMethod( required string methodId ) {
        if ( !variables.REAL_METHODS.findNoCase( arguments.methodId ) ) {
            throw( type = "loginTwoFactor.UnknownMethod", message = "[#arguments.methodId#] is not a two-factor method that can be set up." );
        }
    }

    /**
     * requireId
     *
     * Returns the user's storage id, or throws `loginTwoFactor.InvalidUser`.
     *
     * @user The host's user object.
     */
    private string function requireId( required any user ) {
        var userId = idOf( arguments.user );
        if ( !len( userId ) ) {
            throw( type = "loginTwoFactor.InvalidUser", message = "The user has no id, or an id longer than 100 characters." );
        }
        return userId;
    }

    /**
     * cleanCode
     *
     * Removes the spaces and hyphens people type in a 6-digit code ("123 456").
     *
     * @code The code as typed.
     */
    private string function cleanCode( required string code ) {
        return reReplace( arguments.code, "[\s-]", "", "all" );
    }

    /**
     * hashAll
     *
     * Returns the stored form of each recovery code.
     *
     * @codes The codes as shown to the user.
     */
    private array function hashAll( required array codes ) {
        var hashes = [];
        for ( var code in arguments.codes ) {
            hashes.append( variables.recoveryCodes.toHash( code ) );
        }
        return hashes;
    }

    /**
     * moveToCurrentKey
     *
     * Saves a secret again under the current key after a correct code. A failure here is
     * logged and ignored: the code was right, so the login must still succeed, and
     * reencryptAll() or the next login will try again.
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @storedValue The encrypted value that was read.
     * @secret      The decrypted secret.
     */
    private void function moveToCurrentKey(
        required string userId,
        required string methodId,
        required string storedValue,
        required string secret
    ) {
        try {
            if ( !variables.cipher.isReady() ) {
                return;
            }
            var encrypted = variables.cipher.encrypt( arguments.secret );
            getStorageInstance().updateSecret( arguments.userId, arguments.methodId, arguments.storedValue, encrypted.secret, encrypted.keyLabel );
        } catch ( any e ) {
            variables.log.error( "loginTwoFactor: could not move the [#arguments.methodId#] secret of user [#arguments.userId#] to the current encryption key: #e.message#" );
        }
    }

    /**
     * announceEnrolled
     *
     * Announces `onTwoFactorEnrolled`. A listener that throws is logged and does not undo
     * the enrolment: the user has already been told it worked.
     *
     * @user     The host's user object.
     * @userId   The user's storage id.
     * @methodId The method that was confirmed.
     */
    private void function announceEnrolled( required any user, required string userId, required string methodId ) {
        try {
            variables.interceptorService.announce(
                "onTwoFactorEnrolled",
                { "user" : arguments.user, "userId" : arguments.userId, "methodId" : arguments.methodId }
            );
        } catch ( any e ) {
            variables.log.error( "loginTwoFactor: a listener for onTwoFactorEnrolled failed for user [#arguments.userId#]: #e.message#", e );
        }
    }

}
