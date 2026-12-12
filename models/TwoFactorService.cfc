/**
 * TwoFactorService
 *
 * Everything a host's account screens need to turn two-factor on and off, and the checks
 * behind the login step. It knows nothing about the `cblogin` module, so it can be used
 * without it (for example from an API).
 *
 * Words used here:
 *
 *  - A "real" method proves the user has something: "totp" (an authenticator app), "sms"
 *    (a phone that receives texts) or "email" (a mailbox). Recovery codes are the fallback
 *    and never count as a real method.
 *  - A "sent" method is one where the module sends the code: "sms" and "email".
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
    property name="sentCodes"          inject="SentCodes@loginTwoFactor";
    property name="cipher"             inject="SecretCipher@loginTwoFactor";
    property name="log"                inject="logbox:logger:{this}";

    /**
     * The storage in use. Empty until first needed, then looked up from the `storage`
     * setting. Call setStorage() to supply one directly.
     */
    property name="storage";

    // Best first: the order methods are offered at login.
    variables.REAL_METHODS = [ "totp", "sms", "email" ];
    variables.SENT_METHODS = [ "sms", "email" ];
    // The emailed code that proves a must-enrol user can read the account's mailbox before
    // set-up at login. Never a real method: passing it enrols nothing.
    variables.PROOF_METHOD = "email-proof";

    /**
     * getStatus
     *
     * Returns what a "Security" screen needs to show:
     *
     * {
     *     enabled                : true when the user must enter a code at login,
     *     methods                : { totp, sms, email : { confirmed, pending, destination, replacing, pendingDestination } },
     *     recoveryCodesRemaining : unused recovery codes,
     *     locked                 : true while the user is locked out after wrong codes,
     *     lockedUntil            : when the lock ends, in seconds since 1970 (0 = not locked)
     * }
     *
     * `destination` is the masked address or number ("d***@example.com", "**** 42", with bullets), or "".
     * `replacing` is true while a replacement started with beginReplacement() waits for its
     * code, and `pendingDestination` is then the masked new address or number.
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
            status.methods[ methodId ] = {
                "confirmed"          : false,
                "pending"            : false,
                "destination"        : "",
                "replacing"          : false,
                "pendingDestination" : ""
            };
        }

        if ( record.isEmpty() ) {
            return status;
        }

        for ( var methodId in variables.REAL_METHODS ) {
            if ( record.methods.keyExists( methodId ) ) {
                var method = record.methods[ methodId ];
                status.methods[ methodId ].confirmed   = method.confirmedAt > 0;
                status.methods[ methodId ].pending     = method.confirmedAt == 0;
                status.methods[ methodId ].destination = variables.sentCodes.mask( methodId, destinationOf( method ) );
                if ( method.confirmedAt > 0 ) {
                    var pendingSecret      = fieldOf( method, "pendingSecret" );
                    var pendingDestination = fieldOf( method, "pendingDestination" );
                    status.methods[ methodId ].replacing          = len( pendingSecret ) || len( pendingDestination );
                    status.methods[ methodId ].pendingDestination = variables.sentCodes.mask( methodId, pendingDestination );
                }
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
     * one this module offers and it is switched on in settings. For "totp" the encryptionKey
     * setting must also hold a usable key; for "sms" and "email" the sender must be ready.
     * Use it to decide whether to offer set-up, and before requiring anyone to enrol: a host
     * that forces enrolment while this is false leaves users on a screen they cannot finish.
     *
     * It never throws and never reads the storage.
     *
     * @methodId The method to check: "totp", "sms" or "email".
     */
    boolean function canEnrol( required string methodId ) {
        if ( !variables.REAL_METHODS.findNoCase( arguments.methodId ) || !isSwitchedOn( arguments.methodId ) ) {
            return false;
        }
        if ( isSentMethod( arguments.methodId ) ) {
            return isSenderReady( arguments.methodId );
        }
        return variables.cipher.isReady();
    }

    /**
     * beginEnrolment
     *
     * Starts setting up a method. Nothing changes at login until confirmEnrolment()
     * succeeds. Calling this again replaces the unfinished attempt.
     *
     * For "totp" it creates a new secret and returns `{ methodId, secret, otpAuthUri }`. Show
     * `otpAuthUri` as a QR code and `secret` as text for people who cannot scan, then ask for
     * a code and call confirmEnrolment().
     *
     * For "sms" and "email" pass `destination`, the phone number or email address. A code is
     * sent there and `{ methodId, destination, sent }` is returned, with `destination`
     * masked. `sent` is false when the code could not be sent, for example because the user
     * reached the send limit. Calling this again sends a new code, to the same or a new
     * destination. Call it with named arguments:
     *
     *     beginEnrolment( user = user, methodId = "sms", destination = rc.phone )
     *
     * Throws:
     *  - `loginTwoFactor.UnknownMethod`        the method id is not one this module offers
     *  - `loginTwoFactor.MethodDisabled`       the method is switched off in settings
     *  - `loginTwoFactor.AlreadyEnrolled`      the method is already confirmed; use beginReplacement() to move it
     *  - `loginTwoFactor.EncryptionKeyProblem` "totp" only: the encryptionKey setting is missing or wrong
     *  - `loginTwoFactor.SenderNotReady`       "sms" or "email": the sender is missing or not configured
     *  - `loginTwoFactor.InvalidDestination`   "sms" or "email": the number or address is not usable
     *  - `loginTwoFactor.InvalidUser`          the user has no usable id
     *
     * @user        The host's user object.
     * @methodId    The method to set up: "totp", "sms" or "email".
     * @accountName "totp" only: what the authenticator app shows for the account. Empty uses `user.getUsername()`.
     * @destination "sms" or "email" only: the phone number (international form, "+14155550123") or email address.
     */
    struct function beginEnrolment(
        required any user,
        required string methodId,
        string accountName = "",
        string destination = ""
    ) {
        var setUp      = prepareSetUp( arguments.user, arguments.methodId, arguments.destination );
        var userId     = setUp.userId;
        var isSent     = setUp.isSent;
        var normalised = setUp.destination;

        var storage = getStorageInstance();
        var record  = storage.getUser( userId );
        if ( !record.isEmpty() && record.methods.keyExists( arguments.methodId ) && record.methods[ arguments.methodId ].confirmedAt > 0 ) {
            throw( type = "loginTwoFactor.AlreadyEnrolled", message = "The [#arguments.methodId#] method is already set up for this user. Disable it before setting it up again." );
        }

        if ( isSent ) {
            // Saving the pending method also cancels a code sent for an earlier attempt.
            storage.savePendingMethod( userId, arguments.methodId, "", "", getEpochSeconds(), normalised );
            return {
                "methodId"    : arguments.methodId,
                "destination" : variables.sentCodes.mask( arguments.methodId, normalised ),
                "sent"        : issueCode( arguments.user, userId, arguments.methodId, normalised )
            };
        }

        var secret    = variables.totp.generateSecret();
        var encrypted = variables.cipher.encrypt( secret );

        storage.savePendingMethod( userId, arguments.methodId, encrypted.secret, encrypted.keyLabel, getEpochSeconds() );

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
     * Finishes setting up a method once the user has typed a correct code: from their app
     * for "totp", or the code sent by beginEnrolment() for "sms" and "email". Returns
     * `{ confirmed, recoveryCodes }`.
     *
     * `confirmed` is false when the code is wrong or there is nothing to confirm; the user
     * can try again. When this is the user's first real method, `recoveryCodes` holds their
     * new recovery codes. SHOW THEM NOW: they are not stored in readable form and cannot be
     * fetched again (only replaced, with regenerateRecoveryCodes()).
     *
     * A sent code is checked like a code at login: each try counts toward the lockout, so a
     * 6-digit code cannot be guessed here without limit.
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

        var wasEnrolled = isEnrolled( record );

        if ( isSentMethod( arguments.methodId ) ) {
            // Counted before the check, as at login.
            if ( !registerAttempt( userId, now ) ) {
                return result;
            }
            if ( !storage.consumeCode( userId, arguments.methodId, variables.sentCodes.toHash( arguments.code ), now, false ) ) {
                return result;
            }
            if ( !storage.confirmMethod( userId, arguments.methodId, 0, now ) ) {
                return result;
            }
            storage.clearFailures( userId );
        } else {
            var method = record.methods[ arguments.methodId ];
            var step   = variables.totp.matchStep( variables.cipher.decrypt( method.secret, method.keyLabel ), cleanCode( arguments.code ), now );
            if ( step == 0 ) {
                return result;
            }

            // The step is recorded so the code that confirmed set-up cannot also be used to log in.
            if ( !storage.confirmMethod( userId, arguments.methodId, step, now ) ) {
                return result;
            }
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
     * beginReplacement
     *
     * Starts moving a CONFIRMED method to a new phone number, email address or authenticator
     * app, without turning two-factor off. The method keeps working at login, with its old
     * number, address or app, until confirmReplacement() succeeds. Recovery codes, the lockout
     * and the send count are left alone. Calling this again replaces the unfinished attempt.
     *
     * It returns what beginEnrolment() returns: for "totp" `{ methodId, secret, otpAuthUri }`
     * (a NEW secret: show it as a QR code), for "sms" and "email" `{ methodId, destination,
     * sent }`, with a code sent to the new destination. Call it with named arguments:
     *
     *     beginReplacement( user = user, methodId = "sms", destination = rc.phone )
     *
     * The module does not ask for a code from the current method. Ask for one first, with
     * verifyCode(): otherwise anyone holding the user's session can move their second step to
     * a phone of their own. verifyCode() also takes a recovery code, which covers a lost phone.
     *
     * Throws what beginEnrolment() throws, except `AlreadyEnrolled`, and:
     *  - `loginTwoFactor.NotEnrolled` the method is not confirmed for this user; use beginEnrolment()
     *
     * @user        The host's user object.
     * @methodId    The method to move: "totp", "sms" or "email".
     * @accountName "totp" only: what the authenticator app shows for the account. Empty uses `user.getUsername()`.
     * @destination "sms" or "email" only: the new phone number (international form) or email address.
     */
    struct function beginReplacement(
        required any user,
        required string methodId,
        string accountName = "",
        string destination = ""
    ) {
        var setUp   = prepareSetUp( arguments.user, arguments.methodId, arguments.destination );
        var storage = getStorageInstance();
        var record  = storage.getUser( setUp.userId );

        if ( record.isEmpty() || !record.methods.keyExists( arguments.methodId ) || record.methods[ arguments.methodId ].confirmedAt == 0 ) {
            throw( type = "loginTwoFactor.NotEnrolled", message = "The [#arguments.methodId#] method is not set up for this user, so there is nothing to replace." );
        }

        if ( setUp.isSent ) {
            // Saving the pending replacement also cancels a code sent for an earlier attempt.
            storage.savePendingReplacement( setUp.userId, arguments.methodId, "", "", setUp.destination );
            return {
                "methodId"    : arguments.methodId,
                "destination" : variables.sentCodes.mask( arguments.methodId, setUp.destination ),
                "sent"        : issueCode( arguments.user, setUp.userId, arguments.methodId, setUp.destination, true )
            };
        }

        var secret    = variables.totp.generateSecret();
        var encrypted = variables.cipher.encrypt( secret );

        storage.savePendingReplacement( setUp.userId, arguments.methodId, encrypted.secret, encrypted.keyLabel, "" );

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
     * confirmReplacement
     *
     * Finishes a replacement started with beginReplacement() once the user has typed a
     * correct code: from their new app for "totp", or the code sent to the new destination
     * for "sms" and "email". The new secret or destination then takes the old one's place in
     * one step. Returns true when it did.
     *
     * Returns false when the code is wrong or expired, nothing is waiting to be confirmed, or
     * (for "sms" and "email") the user is locked out. A sent code is checked like a code at
     * login: each try counts toward the lockout.
     *
     * Throws `loginTwoFactor.EncryptionKeyProblem` ("totp") when the new secret cannot be
     * decrypted, for example because its key was removed. Call beginReplacement() again.
     *
     * @user     The host's user object.
     * @methodId The method being moved.
     * @code     The code the user typed.
     */
    boolean function confirmReplacement( required any user, required string methodId, required string code ) {
        requireRealMethod( arguments.methodId );

        var userId  = requireId( arguments.user );
        var storage = getStorageInstance();
        var record  = storage.getUser( userId );
        var now     = getEpochSeconds();

        if ( record.isEmpty() || !record.methods.keyExists( arguments.methodId ) || record.methods[ arguments.methodId ].confirmedAt == 0 ) {
            return false;
        }

        var method = record.methods[ arguments.methodId ];

        if ( isSentMethod( arguments.methodId ) ) {
            if ( !len( fieldOf( method, "pendingDestination" ) ) ) {
                return false;
            }
            // Counted before the check, as at login.
            if ( !registerAttempt( userId, now ) ) {
                return false;
            }
            if ( !storage.consumeReplacementCode( userId, arguments.methodId, variables.sentCodes.toHash( arguments.code ), now ) ) {
                return false;
            }
            storage.clearFailures( userId );
            return true;
        }

        var pendingSecret = fieldOf( method, "pendingSecret" );
        if ( !len( pendingSecret ) ) {
            return false;
        }

        var step = variables.totp.matchStep(
            variables.cipher.decrypt( pendingSecret, fieldOf( method, "pendingKeyLabel" ) ),
            cleanCode( arguments.code ),
            now
        );
        if ( step == 0 ) {
            return false;
        }

        // The swap records the step, so the code that confirmed it cannot also log in.
        return storage.confirmReplacementSecret( userId, arguments.methodId, pendingSecret, step );
    }

    /**
     * cancelReplacement
     *
     * Abandons a replacement started with beginReplacement(): forgets the new secret or
     * destination and the code sent for it. The confirmed method is left exactly as it was
     * and keeps working at login. Does nothing when no replacement is waiting, or the user
     * or method has nothing stored. Use it for a "Cancel" button on a change screen.
     *
     * Needs the storage method clearPendingReplacement(), added in 0.5.0.
     *
     * Throws `loginTwoFactor.UnknownMethod` when the method id is not "totp", "sms" or "email".
     *
     * @user     The host's user object.
     * @methodId The method whose replacement to abandon.
     */
    void function cancelReplacement( required any user, required string methodId ) {
        requireRealMethod( arguments.methodId );

        var userId = idOf( arguments.user );
        if ( len( userId ) ) {
            getStorageInstance().clearPendingReplacement( userId, arguments.methodId );
        }
    }

    /**
     * disableMethod
     *
     * Turns one method off for a user. Disabling the last real method removes everything
     * stored for the user, recovery codes included, and they log in with a password alone.
     * "recovery" deletes the user's recovery codes and leaves the rest.
     *
     * @user     The host's user object.
     * @methodId The method to remove: "totp", "sms", "email" or "recovery".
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
     * The user then logs in with a password alone until they enrol again. The count of codes
     * sent recently is kept, so the send limit still holds.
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
     * getActiveMethods
     *
     * Returns the methods this user can use at login, best first, with "recovery" always
     * last, as an array of `{ id, destination }`. `destination` is the masked address or
     * number for "sms" and "email", and "" for the others. An empty array means the user has
     * not enrolled.
     *
     * A method switched off in settings is still returned for a user who confirmed it:
     * the setting stops new set-ups, it never removes someone's second step.
     *
     * @user The host's user object.
     */
    array function getActiveMethods( required any user ) {
        var userId = idOf( arguments.user );
        if ( !len( userId ) ) {
            return [];
        }

        var record  = getStorageInstance().getUser( userId );
        var methods = [];

        if ( record.isEmpty() ) {
            return methods;
        }

        for ( var methodId in variables.REAL_METHODS ) {
            if ( record.methods.keyExists( methodId ) && record.methods[ methodId ].confirmedAt > 0 ) {
                methods.append( {
                    "id"          : methodId,
                    "destination" : variables.sentCodes.mask( methodId, destinationOf( record.methods[ methodId ] ) )
                } );
            }
        }

        if ( methods.len() && record.recoveryCodesRemaining > 0 ) {
            methods.append( { "id" : "recovery", "destination" : "" } );
        }

        return methods;
    }

    /**
     * getActiveMethodIds
     *
     * The ids from getActiveMethods(): best first, "recovery" last, empty when the user has
     * not enrolled.
     *
     * @user The host's user object.
     */
    array function getActiveMethodIds( required any user ) {
        return getActiveMethods( arguments.user ).map( function( method ) {
            return method.id;
        } );
    }

    /**
     * requiresEnrolment
     *
     * For cblogin's required set-up at login. Returns true when this user must set up a
     * two-factor method before the login can end: they have no confirmed method and the
     * host's `enrolmentPolicy` says they must. Returns false for a user with a confirmed method.
     *
     * Throws, and so refuses the login, whenever the answer cannot be trusted. Answering
     * false then would log the user in on the password alone:
     *  - `loginTwoFactor.InvalidUser`            the user has no usable id
     *  - `loginTwoFactor.NoEnrolmentPolicy`      the `enrolmentPolicy` setting is empty
     *  - `loginTwoFactor.EnrolmentPolicyProblem` the policy answered something other than true or false
     *  - whatever the storage or the policy throws
     *
     * @user The host's user object.
     */
    boolean function requiresEnrolment( required any user ) {
        var record = getStorageInstance().getUser( requireId( arguments.user ) );
        if ( isEnrolled( record ) ) {
            return false;
        }
        return policyRequires( arguments.user );
    }

    /**
     * getProofMethod
     *
     * The proof method to offer at login, as `{ id : "email-proof", destination }` with the
     * account's address masked, or `{}` when there is none to offer. There is one only for a
     * user with no confirmed method whom the `enrolmentPolicy` requires to set up, and only
     * when the site offers a set-up other than emailed codes (setting up emailed codes is
     * the same proof). It is offered even while the user is locked or at the send limit, so
     * the proof cannot be skipped by using those up.
     *
     * With `enrolmentPolicy` empty it returns `{}` without asking anything. Otherwise it
     * throws when the storage or the policy fails, as requiresEnrolment() does.
     *
     * @user The host's user object.
     */
    struct function getProofMethod( required any user ) {
        if ( !needsProof() ) {
            return {};
        }
        var userId = idOf( arguments.user );
        if ( !len( userId ) || isEnrolled( getStorageInstance().getUser( userId ) ) || !policyRequires( arguments.user ) ) {
            return {};
        }
        return {
            "id"          : variables.PROOF_METHOD,
            "destination" : variables.sentCodes.mask( "email", proofAddress( arguments.user ) )
        };
    }

    /**
     * getSetUpMethodIds
     *
     * The methods a user may set up during required set-up at login, best first: those
     * canEnrol() allows, from "totp", "sms" and "email". "email" needs an `enrolmentPolicy`,
     * because its code goes to the policy's emailOf() and never to a typed address.
     *
     * When the user skipped the emailed proof (see getProofMethod(): there is none unless
     * the site offers a set-up other than emailed codes), only "email" is listed. Setting up
     * emailed codes to the account's own address is then the proof. With no `enrolmentPolicy`
     * there is no proof and no account address, so the list is empty. Reads no storage.
     */
    array function getSetUpMethodIds() {
        var hasPolicy = len( variables.settings.enrolmentPolicy ) > 0;
        var ids       = [];
        for ( var methodId in variables.REAL_METHODS ) {
            if ( !canEnrol( methodId ) ) {
                continue;
            }
            if ( methodId == "email" ? hasPolicy : needsProof() ) {
                ids.append( methodId );
            }
        }
        return ids;
    }

    /**
     * isLocked
     *
     * True while the user is locked out after too many wrong codes, whether or not they
     * have a confirmed method (getStatus() reports the lock only for an enrolled user).
     *
     * @user The host's user object.
     */
    boolean function isLocked( required any user ) {
        var userId = idOf( arguments.user );
        if ( !len( userId ) ) {
            return false;
        }
        var record = getStorageInstance().getUser( userId );
        return !record.isEmpty() && record.lockedUntil > getEpochSeconds();
    }

    /**
     * getAccountAddress
     *
     * The account's own email address, from the `enrolmentPolicy`'s emailOf(), normalised.
     * Set-up at login sends emailed codes only here, never to an address from a form.
     *
     * Throws `loginTwoFactor.NoEnrolmentPolicy` when no policy is set, and
     * `loginTwoFactor.InvalidDestination` (with a message the user can be shown) when the
     * account has no usable address.
     *
     * @user The host's user object.
     */
    string function getAccountAddress( required any user ) {
        if ( !len( variables.settings.enrolmentPolicy ) ) {
            throw(
                type    = "loginTwoFactor.NoEnrolmentPolicy",
                message = "Emailed codes at set-up go to the account's own address, but the loginTwoFactor enrolmentPolicy setting is empty."
            );
        }
        var address = variables.wirebox.getInstance( variables.settings.enrolmentPolicy ).emailOf( arguments.user );
        try {
            return variables.sentCodes.normaliseDestination( "email", isNull( address ) ? "" : address );
        } catch ( any e ) {
            if ( e.type != "loginTwoFactor.InvalidDestination" ) {
                rethrow;
            }
            throw(
                type    = "loginTwoFactor.InvalidDestination",
                message = "Your account has no email address a code can be sent to. Choose another way to receive codes."
            );
        }
    }

    /**
     * sendCode
     *
     * Sends a new code for a confirmed "sms" or "email" method, at login. The new code
     * replaces any code sent before. Returns true when the code was handed to the sender.
     *
     * For "email-proof" (see getProofMethod()) it emails a code to the account's own
     * address, from the policy's emailOf(). The proof shares the user's send limit and lockout.
     *
     * Returns false, without throwing, when the user has no such confirmed method, is
     * locked out, has reached the send limit (`sendLimit`), or when the sender is not ready
     * or fails. Only a storage failure (or, for "email-proof", a policy failure) throws.
     *
     * @user     The host's user object.
     * @methodId "sms", "email" or "email-proof".
     */
    boolean function sendCode( required any user, required string methodId ) {
        if ( arguments.methodId == variables.PROOF_METHOD ) {
            return sendProofCode( arguments.user );
        }

        var userId = idOf( arguments.user );
        if ( !len( userId ) || !isSentMethod( arguments.methodId ) ) {
            return false;
        }

        var record = getStorageInstance().getUser( userId );
        if (
            record.isEmpty() ||
            !record.methods.keyExists( arguments.methodId ) ||
            record.methods[ arguments.methodId ].confirmedAt == 0 ||
            record.lockedUntil > getEpochSeconds()
        ) {
            return false;
        }

        return issueCode( arguments.user, userId, arguments.methodId, destinationOf( record.methods[ arguments.methodId ] ) );
    }

    /**
     * verifyCode
     *
     * Checks a code at login. Returns true only when the code is right for this user and
     * method, has not been used before, has not expired, and the user is not locked out.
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
     * "email-proof" is checked the same way (counted first, single use, expiring), only for
     * a user with no confirmed method. A right proof code enrols nothing.
     *
     * @methodId The method the code is for: "totp", "sms", "email", "recovery" or "email-proof".
     * @code     The submitted code.
     */
    boolean function verifyCode( required any user, required string methodId, required string code ) {
        var userId  = idOf( arguments.user );
        var storage = getStorageInstance();

        if ( !len( userId ) ) {
            return false;
        }

        var record = storage.getUser( userId );

        if ( arguments.methodId == variables.PROOF_METHOD ) {
            return verifyProofCode( userId, record, arguments.code );
        }

        if ( !isEnrolled( record ) ) {
            return false;
        }

        var now    = getEpochSeconds();
        var isTotp = arguments.methodId == "totp" && record.methods.keyExists( "totp" ) && record.methods.totp.confirmedAt > 0;
        var secret = "";

        // Decrypt before counting the attempt. A missing key is our fault, not a wrong
        // guess, so it must throw without moving the user toward a lockout.
        if ( isTotp ) {
            secret = variables.cipher.decrypt( record.methods.totp.secret, record.methods.totp.keyLabel );
        }

        if ( !registerAttempt( userId, now ) ) {
            return false;
        }

        var accepted = false;

        if ( isTotp ) {
            var step = variables.totp.matchStep( secret, cleanCode( arguments.code ), now );
            // advanceStep() fails when this step was already used: the code works once.
            accepted = step > 0 && storage.advanceStep( userId, "totp", step );
        } else if ( isSentMethod( arguments.methodId ) ) {
            // consumeCode() checks the method is confirmed, the code unexpired, and clears it.
            accepted = storage.consumeCode( userId, arguments.methodId, variables.sentCodes.toHash( arguments.code ), now, true );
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
     * isSwitchedOn
     *
     * True when the `methods` setting allows new set-ups of this method.
     *
     * @methodId The method id.
     */
    private boolean function isSwitchedOn( required string methodId ) {
        return variables.settings.methods.keyExists( arguments.methodId ) && variables.settings.methods[ arguments.methodId ];
    }

    /**
     * isSentMethod
     *
     * True for the methods whose codes the module sends: "sms" and "email".
     *
     * @methodId The method id.
     */
    private boolean function isSentMethod( required string methodId ) {
        return variables.SENT_METHODS.findNoCase( arguments.methodId ) > 0;
    }

    /**
     * isSenderReady
     *
     * True when the sender named for this method in the `senders` setting can be found and,
     * when it has an isReady() method, says it is ready. Never throws.
     *
     * @methodId "sms" or "email".
     */
    private boolean function isSenderReady( required string methodId ) {
        try {
            var sender = getSender( arguments.methodId );
            return structKeyExists( sender, "isReady" ) ? sender.isReady() : true;
        } catch ( any e ) {
            variables.log.error( "loginTwoFactor: the sender for [#arguments.methodId#] could not be loaded: #e.message#" );
            return false;
        }
    }

    /**
     * getSender
     *
     * Returns the sender named for a method in the `senders` setting.
     *
     * @methodId "sms" or "email".
     */
    private any function getSender( required string methodId ) {
        // The proof is an email, sent by the email sender.
        var senderKey = arguments.methodId == variables.PROOF_METHOD ? "email" : arguments.methodId;
        return variables.wirebox.getInstance( variables.settings.senders[ senderKey ] );
    }

    /**
     * needsProof
     *
     * True when a must-enrol user has to pass the emailed proof before set-up: an
     * `enrolmentPolicy` is set and the site offers a set-up other than emailed codes. When
     * emailed codes are the only set-up, setting them up is the same proof. Reads no storage.
     */
    private boolean function needsProof() {
        return len( variables.settings.enrolmentPolicy ) && ( canEnrol( "totp" ) || canEnrol( "sms" ) );
    }

    /**
     * policyRequires
     *
     * Asks the host's `enrolmentPolicy` whether this user must set up two-factor. Returns a
     * strict boolean, or throws `loginTwoFactor.NoEnrolmentPolicy` (no policy set) or
     * `loginTwoFactor.EnrolmentPolicyProblem` (an answer other than true or false).
     *
     * @user The host's user object.
     */
    private boolean function policyRequires( required any user ) {
        if ( !len( variables.settings.enrolmentPolicy ) ) {
            throw(
                type    = "loginTwoFactor.NoEnrolmentPolicy",
                message = "Required set-up at login is on in cblogin, but the loginTwoFactor enrolmentPolicy setting is empty."
            );
        }

        var answer = variables.wirebox.getInstance( variables.settings.enrolmentPolicy ).mustEnrol( arguments.user );

        // "yes", 1 and the like are booleans to CFML, but a policy returning them is broken.
        if (
            isNull( answer ) || !isSimpleValue( answer ) || !isBoolean( answer ) ||
            !( isInstanceOf( answer, "java.lang.Boolean" ) || compareNoCase( toString( answer ), "true" ) == 0 || compareNoCase( toString( answer ), "false" ) == 0 )
        ) {
            throw(
                type    = "loginTwoFactor.EnrolmentPolicyProblem",
                message = "The enrolmentPolicy's mustEnrol() must return true or false."
            );
        }

        return answer ? true : false;
    }

    /**
     * proofAddress
     *
     * The account's own email address from the policy's emailOf(), normalised, or "" when it
     * is not a usable address. A proof code is never sent to an address from a form.
     *
     * @user The host's user object.
     */
    private string function proofAddress( required any user ) {
        var address = variables.wirebox.getInstance( variables.settings.enrolmentPolicy ).emailOf( arguments.user );
        try {
            return variables.sentCodes.normaliseDestination( "email", isNull( address ) ? "" : address );
        } catch ( any e ) {
            if ( e.type != "loginTwoFactor.InvalidDestination" ) {
                rethrow;
            }
            variables.log.error( "loginTwoFactor: user [#idOf( arguments.user )#] must set up two-factor, but the enrolmentPolicy's emailOf() gave no usable address, so no proof code can be sent." );
            return "";
        }
    }

    /**
     * sendProofCode
     *
     * Emails a proof code to the account's own address. Returns false when no proof is
     * offered to this user, they are locked or at the send limit, or the email failed.
     *
     * @user The host's user object.
     */
    private boolean function sendProofCode( required any user ) {
        var userId = idOf( arguments.user );
        if ( !len( userId ) || !needsProof() ) {
            return false;
        }

        var storage = getStorageInstance();
        var record  = storage.getUser( userId );
        var now     = getEpochSeconds();

        if ( isEnrolled( record ) || ( !record.isEmpty() && record.lockedUntil > now ) || !policyRequires( arguments.user ) ) {
            return false;
        }

        var address = proofAddress( arguments.user );
        if ( !len( address ) ) {
            return false;
        }

        // A pending method row holds the code. It is never confirmed, so it never counts as
        // a method. Write it only when it is missing or the address changed: writing it
        // clears the code, and a send then refused by the limit would wipe the last good one.
        if (
            record.isEmpty() ||
            !record.methods.keyExists( variables.PROOF_METHOD ) ||
            destinationOf( record.methods[ variables.PROOF_METHOD ] ) != address
        ) {
            storage.savePendingMethod( userId, variables.PROOF_METHOD, "", "", now, address );
        }
        return issueCode( arguments.user, userId, variables.PROOF_METHOD, address );
    }

    /**
     * verifyProofCode
     *
     * Checks a proof code. The attempt is counted BEFORE the check, as at login. Refused for
     * a user with a confirmed method: a proof code is never a way in for them.
     *
     * @userId The user's storage id.
     * @record What storage.getUser() returned.
     * @code   The submitted code.
     */
    private boolean function verifyProofCode( required string userId, required struct record, required string code ) {
        if ( arguments.record.isEmpty() || isEnrolled( arguments.record ) ) {
            return false;
        }

        var storage = getStorageInstance();
        var now     = getEpochSeconds();

        if ( !registerAttempt( arguments.userId, now ) ) {
            return false;
        }
        if ( !storage.consumeCode( arguments.userId, variables.PROOF_METHOD, variables.sentCodes.toHash( arguments.code ), now, false ) ) {
            return false;
        }

        storage.clearFailures( arguments.userId );
        return true;
    }

    /**
     * issueCode
     *
     * Creates, stores and sends a new code for a sent method, pending or confirmed. The order
     * matters:
     *
     *  1. A sender that is not ready refuses at once, without using up the send limit.
     *  2. The send is counted BEFORE anything is sent, so parallel requests cannot pass the limit.
     *  3. The code is stored BEFORE it is sent, so a quick user can never type a code the
     *     module does not know yet.
     *
     * Returns false when any step refuses or the sender fails. A failed send still counts.
     *
     * @user        The host's user object.
     * @userId      The user's storage id.
     * @methodId    "sms" or "email".
     * @destination The address or number, unmasked.
     * @replacement True when the code confirms a replacement's new destination. It is then
     *              stored apart from the login code, so it can never log in.
     */
    private boolean function issueCode(
        required any user,
        required string userId,
        required string methodId,
        required string destination,
        boolean replacement = false
    ) {
        if ( !len( arguments.destination ) || !isSenderReady( arguments.methodId ) ) {
            return false;
        }

        var storage = getStorageInstance();
        var now     = getEpochSeconds();
        var limit   = variables.settings.sendLimit;

        if ( !storage.registerSend( arguments.userId, limit.maxSends, now, now - ( limit.perMinutes * 60 ) ) ) {
            return false;
        }

        var code      = variables.sentCodes.generate();
        var codeHash  = variables.sentCodes.toHash( code );
        var expiresAt = now + ( variables.settings.codeMinutes * 60 );
        if ( arguments.replacement ) {
            storage.saveReplacementCode( arguments.userId, arguments.methodId, codeHash, expiresAt );
        } else {
            storage.saveCode( arguments.userId, arguments.methodId, codeHash, expiresAt );
        }

        var sent = false;
        try {
            var answer = getSender( arguments.methodId ).send( arguments.user, arguments.methodId, arguments.destination, code );
            sent = !isNull( answer ) && isBoolean( answer ) && answer;
        } catch ( any e ) {
            variables.log.error( "loginTwoFactor: the [#arguments.methodId#] sender failed for user [#arguments.userId#]: #e.type# #e.message#" );
        }

        if ( !sent ) {
            variables.log.error( "loginTwoFactor: a [#arguments.methodId#] code for user [#arguments.userId#] to #variables.sentCodes.mask( arguments.methodId, arguments.destination )# was not sent." );
        }

        return sent;
    }

    /**
     * registerAttempt
     *
     * Counts one attempt at a code toward the lockout. Returns false when the user is locked.
     *
     * @userId The user's storage id.
     * @now    The current time.
     */
    private boolean function registerAttempt( required string userId, required numeric now ) {
        return getStorageInstance().registerAttempt(
            arguments.userId,
            variables.settings.lockout.maxFailures,
            arguments.now,
            arguments.now + ( variables.settings.lockout.minutes * 60 )
        );
    }

    /**
     * destinationOf
     *
     * The stored destination of a method, or "". A storage written for 0.x has no
     * `destination`, and must still serve authenticator apps.
     *
     * @method One method from storage.getUser().
     */
    private string function destinationOf( required struct method ) {
        return fieldOf( arguments.method, "destination" );
    }

    /**
     * fieldOf
     *
     * One text field of a stored method, or "" when the storage did not return it. A storage
     * written for an older version lacks the newer fields and must keep working.
     *
     * @method One method from storage.getUser().
     * @name   The field, such as "destination" or "pendingSecret".
     */
    private string function fieldOf( required struct method, required string name ) {
        return arguments.method.keyExists( arguments.name ) && !isNull( arguments.method[ arguments.name ] ) ? arguments.method[ arguments.name ] : "";
    }

    /**
     * prepareSetUp
     *
     * The checks beginEnrolment() and beginReplacement() share, made before anything is
     * stored or sent. Returns `{ userId, isSent, destination }`, with `destination`
     * normalised ("" for "totp"). Throws `UnknownMethod`, `MethodDisabled`, `InvalidUser`,
     * `SenderNotReady`, `EncryptionKeyProblem` or `InvalidDestination`.
     *
     * @user        The host's user object.
     * @methodId    The method being set up.
     * @destination The phone number or email address as typed, or "".
     */
    private struct function prepareSetUp( required any user, required string methodId, required string destination ) {
        requireRealMethod( arguments.methodId );

        if ( !isSwitchedOn( arguments.methodId ) ) {
            throw( type = "loginTwoFactor.MethodDisabled", message = "The [#arguments.methodId#] method is switched off in the loginTwoFactor settings." );
        }

        var userId = requireId( arguments.user );
        var isSent = isSentMethod( arguments.methodId );

        if ( isSent && !isSenderReady( arguments.methodId ) ) {
            variables.log.error( "loginTwoFactor: nobody can set up the [#arguments.methodId#] method because its sender (the senders.#arguments.methodId# setting) is missing or not configured." );
            throw( type = "loginTwoFactor.SenderNotReady", message = "Two-factor set-up is unavailable: codes cannot be sent by #arguments.methodId# right now." );
        }

        if ( !isSent && !variables.cipher.isReady() ) {
            variables.log.error( "loginTwoFactor: nobody can set up an authenticator app because the encryptionKey setting is missing or invalid. Create a key with generateSecretKey( ""AES"", 256 )." );
            throw( type = "loginTwoFactor.EncryptionKeyProblem", message = "Two-factor set-up is unavailable: the encryption key is missing or invalid." );
        }

        return {
            "userId"      : userId,
            "isSent"      : isSent,
            "destination" : isSent
                ? variables.sentCodes.normaliseDestination( arguments.methodId, arguments.destination, variables.settings.smsCountryCodes )
                : ""
        };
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
        return variables.sentCodes.normaliseCode( arguments.code );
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
