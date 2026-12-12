/**
 * MemoryTwoFactorStorage
 *
 * Keeps everything in a struct in memory. For tests and local trials ONLY: every enrolment
 * is lost when the application restarts, and a user without a record logs in with a
 * password alone.
 *
 * It follows interfaces/ITwoFactorStorage.cfc. Each method runs inside one exclusive lock,
 * which is what makes the "atomic" methods atomic here.
 */
component singleton {

    variables.users = {};

    /**
     * getUser
     *
     * @userId The user's id.
     */
    struct function getUser( required string userId ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return {};
            }

            var record    = variables.users[ arguments.userId ];
            var remaining = 0;
            for ( var hash in record.recoveryCodes ) {
                if ( record.recoveryCodes[ hash ] == 0 ) {
                    remaining++;
                }
            }

            // Copies without the sent codes: the interface never hands them out.
            var methods = {};
            for ( var methodId in record.methods ) {
                var method          = record.methods[ methodId ];
                methods[ methodId ] = {
                    "secret"             : method.secret,
                    "keyLabel"           : method.keyLabel,
                    "lastStep"           : method.lastStep,
                    "confirmedAt"        : method.confirmedAt,
                    "destination"        : method.destination,
                    "pendingSecret"      : method.pendingSecret,
                    "pendingKeyLabel"    : method.pendingKeyLabel,
                    "pendingDestination" : method.pendingDestination
                };
            }

            return {
                "failedCount"            : record.failedCount,
                "lockedUntil"            : record.lockedUntil,
                "methods"                : methods,
                "recoveryCodesRemaining" : remaining
            };
        }
    }

    /**
     * savePendingMethod
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @secret      The encrypted secret, or "".
     * @keyLabel    Which encryption key encrypted it, or "".
     * @now         The current time.
     * @destination The address or number codes are sent to, or "".
     */
    void function savePendingMethod(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required numeric now,
        string destination = ""
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                variables.users[ arguments.userId ] = {
                    "failedCount"     : 0,
                    "lockedUntil"     : 0,
                    "sendCount"       : 0,
                    "sendWindowStart" : 0,
                    "methods"         : {},
                    "recoveryCodes"   : {}
                };
            }

            var methods = variables.users[ arguments.userId ].methods;
            if ( methods.keyExists( arguments.methodId ) && methods[ arguments.methodId ].confirmedAt > 0 ) {
                return;
            }

            // A brand new struct, so a code sent for an earlier attempt is gone.
            methods[ arguments.methodId ] = {
                "secret"        : arguments.secret,
                "keyLabel"      : arguments.keyLabel,
                "lastStep"      : 0,
                "confirmedAt"   : 0,
                "destination"   : arguments.destination,
                "codeHash"      : "",
                "codeExpiresAt" : 0
            };
            clearReplacement( methods[ arguments.methodId ] );
        }
    }

    /**
     * confirmMethod
     *
     * @userId   The user's id.
     * @methodId The method.
     * @step     The step of the code used.
     * @now      The current time.
     */
    boolean function confirmMethod( required string userId, required string methodId, required numeric step, required numeric now ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() || method.confirmedAt > 0 ) {
                return false;
            }
            method.confirmedAt = arguments.now;
            method.lastStep    = arguments.step;
            return true;
        }
    }

    /**
     * deleteMethod
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function deleteMethod( required string userId, required string methodId ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( variables.users.keyExists( arguments.userId ) ) {
                variables.users[ arguments.userId ].methods.delete( arguments.methodId );
            }
        }
    }

    /**
     * registerAttempt
     *
     * @userId      The user's id.
     * @maxFailures The count at which the user is locked.
     * @now         The current time.
     * @lockUntil   When a lock set by this call ends.
     */
    boolean function registerAttempt(
        required string userId,
        required numeric maxFailures,
        required numeric now,
        required numeric lockUntil
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return false;
            }

            var record = variables.users[ arguments.userId ];
            if ( record.lockedUntil > arguments.now ) {
                return false;
            }

            record.failedCount++;
            if ( record.failedCount >= arguments.maxFailures ) {
                record.lockedUntil = arguments.lockUntil;
            }
            return true;
        }
    }

    /**
     * clearFailures
     *
     * @userId The user's id.
     */
    void function clearFailures( required string userId ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( variables.users.keyExists( arguments.userId ) ) {
                variables.users[ arguments.userId ].failedCount = 0;
                variables.users[ arguments.userId ].lockedUntil = 0;
            }
        }
    }

    /**
     * advanceStep
     *
     * @userId   The user's id.
     * @methodId The method.
     * @step     The step of the accepted code.
     */
    boolean function advanceStep( required string userId, required string methodId, required numeric step ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() || method.confirmedAt == 0 || method.lastStep >= arguments.step ) {
                return false;
            }
            method.lastStep = arguments.step;
            return true;
        }
    }

    /**
     * replaceRecoveryCodes
     *
     * @userId The user's id.
     * @hashes The hashes of the new codes.
     * @now    The current time.
     */
    void function replaceRecoveryCodes( required string userId, required array hashes, required numeric now ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return;
            }
            var codes = {};
            for ( var hash in arguments.hashes ) {
                codes[ hash ] = 0;
            }
            variables.users[ arguments.userId ].recoveryCodes = codes;
        }
    }

    /**
     * consumeRecoveryCode
     *
     * @userId The user's id.
     * @hash   The hash of the submitted code.
     * @now    The current time.
     */
    boolean function consumeRecoveryCode( required string userId, required string hash, required numeric now ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return false;
            }
            var codes = variables.users[ arguments.userId ].recoveryCodes;
            if ( !codes.keyExists( arguments.hash ) || codes[ arguments.hash ] != 0 ) {
                return false;
            }
            codes[ arguments.hash ] = arguments.now;
            return true;
        }
    }

    /**
     * deleteUser
     *
     * @userId The user's id.
     */
    void function deleteUser( required string userId ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return;
            }
            // The send count stays, so turning a method off and on cannot reset the send limit.
            var record           = variables.users[ arguments.userId ];
            record.methods       = {};
            record.recoveryCodes = {};
            record.failedCount   = 0;
            record.lockedUntil   = 0;
        }
    }

    /**
     * saveCode
     *
     * @userId    The user's id.
     * @methodId  The method.
     * @codeHash  The hash of the code.
     * @expiresAt When the code stops working.
     */
    void function saveCode( required string userId, required string methodId, required string codeHash, required numeric expiresAt ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() ) {
                return;
            }
            method.codeHash      = arguments.codeHash;
            method.codeExpiresAt = arguments.expiresAt;
        }
    }

    /**
     * consumeCode
     *
     * @userId    The user's id.
     * @methodId  The method.
     * @codeHash  The hash of the submitted code.
     * @now       The current time.
     * @confirmed Whether the method must be confirmed (true) or pending (false).
     */
    boolean function consumeCode(
        required string userId,
        required string methodId,
        required string codeHash,
        required numeric now,
        required boolean confirmed
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if (
                method.isEmpty() ||
                ( method.confirmedAt > 0 ? 1 : 0 ) != ( arguments.confirmed ? 1 : 0 ) ||
                !len( method.codeHash ) ||
                compare( method.codeHash, arguments.codeHash ) != 0 ||
                method.codeExpiresAt <= arguments.now
            ) {
                return false;
            }
            method.codeHash      = "";
            method.codeExpiresAt = 0;
            return true;
        }
    }

    /**
     * registerSend
     *
     * @userId       The user's id.
     * @maxSends     The most sends in one window.
     * @now          The current time.
     * @windowCutoff A window that started at or before this time is over.
     */
    boolean function registerSend(
        required string userId,
        required numeric maxSends,
        required numeric now,
        required numeric windowCutoff
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                return false;
            }

            var record = variables.users[ arguments.userId ];
            if ( record.sendWindowStart <= arguments.windowCutoff ) {
                record.sendWindowStart = arguments.now;
                record.sendCount       = 1;
                return true;
            }
            if ( record.sendCount < arguments.maxSends ) {
                record.sendCount++;
                return true;
            }
            return false;
        }
    }

    /**
     * savePendingReplacement
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @secret      The new encrypted secret, or "".
     * @keyLabel    Which encryption key encrypted it, or "".
     * @destination The new address or number, or "".
     */
    void function savePendingReplacement(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required string destination
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() || method.confirmedAt == 0 ) {
                return;
            }
            clearReplacement( method );
            method.pendingSecret      = arguments.secret;
            method.pendingKeyLabel    = arguments.keyLabel;
            method.pendingDestination = arguments.destination;
        }
    }

    /**
     * saveReplacementCode
     *
     * @userId    The user's id.
     * @methodId  The method.
     * @codeHash  The hash of the code.
     * @expiresAt When the code stops working.
     */
    void function saveReplacementCode( required string userId, required string methodId, required string codeHash, required numeric expiresAt ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() || method.confirmedAt == 0 || !len( method.pendingDestination ) ) {
                return;
            }
            method.pendingCodeHash      = arguments.codeHash;
            method.pendingCodeExpiresAt = arguments.expiresAt;
        }
    }

    /**
     * consumeReplacementCode
     *
     * @userId   The user's id.
     * @methodId The method.
     * @codeHash The hash of the submitted code.
     * @now      The current time.
     */
    boolean function consumeReplacementCode(
        required string userId,
        required string methodId,
        required string codeHash,
        required numeric now
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if (
                method.isEmpty() ||
                method.confirmedAt == 0 ||
                !len( method.pendingCodeHash ) ||
                compare( method.pendingCodeHash, arguments.codeHash ) != 0 ||
                method.pendingCodeExpiresAt <= arguments.now
            ) {
                return false;
            }
            method.destination   = method.pendingDestination;
            method.codeHash      = "";
            method.codeExpiresAt = 0;
            clearReplacement( method );
            return true;
        }
    }

    /**
     * confirmReplacementSecret
     *
     * @userId        The user's id.
     * @methodId      The method.
     * @pendingSecret The pending secret that was read.
     * @step          The step of the code used.
     */
    boolean function confirmReplacementSecret(
        required string userId,
        required string methodId,
        required string pendingSecret,
        required numeric step
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if (
                method.isEmpty() ||
                method.confirmedAt == 0 ||
                !len( method.pendingSecret ) ||
                compare( method.pendingSecret, arguments.pendingSecret ) != 0
            ) {
                return false;
            }
            method.secret   = method.pendingSecret;
            method.keyLabel = method.pendingKeyLabel;
            method.lastStep = arguments.step;
            clearReplacement( method );
            return true;
        }
    }

    /**
     * clearPendingReplacement
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function clearPendingReplacement( required string userId, required string methodId ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( !method.isEmpty() ) {
                clearReplacement( method );
            }
        }
    }

    /**
     * countSecretsByKey
     */
    struct function countSecretsByKey() {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var counts = {};
            for ( var userId in variables.users ) {
                var methods = variables.users[ userId ].methods;
                for ( var methodId in methods ) {
                    // A method without a secret (email, SMS) is not counted.
                    if ( !len( methods[ methodId ].secret ) ) {
                        continue;
                    }
                    var label = methods[ methodId ].keyLabel;
                    counts[ label ] = ( counts.keyExists( label ) ? counts[ label ] : 0 ) + 1;
                }
            }
            return counts;
        }
    }

    /**
     * getSecretsByKey
     *
     * @keyLabel The key's label.
     * @max      The most rows to return.
     */
    array function getSecretsByKey( required string keyLabel, required numeric max ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var rows = [];
            for ( var userId in variables.users ) {
                var methods = variables.users[ userId ].methods;
                for ( var methodId in methods ) {
                    if ( len( methods[ methodId ].secret ) && methods[ methodId ].keyLabel == arguments.keyLabel && rows.len() < arguments.max ) {
                        rows.append( {
                            "userId"   : userId,
                            "methodId" : methodId,
                            "secret"   : methods[ methodId ].secret,
                            "keyLabel" : methods[ methodId ].keyLabel
                        } );
                    }
                }
            }
            return rows;
        }
    }

    /**
     * updateSecret
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @oldSecret   The stored value that was read.
     * @newSecret   The value to store.
     * @newKeyLabel The label of the key that encrypted `newSecret`.
     */
    boolean function updateSecret(
        required string userId,
        required string methodId,
        required string oldSecret,
        required string newSecret,
        required string newKeyLabel
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            var method = findMethod( arguments.userId, arguments.methodId );
            if ( method.isEmpty() || compare( method.secret, arguments.oldSecret ) != 0 ) {
                return false;
            }
            method.secret   = arguments.newSecret;
            method.keyLabel = arguments.newKeyLabel;
            return true;
        }
    }

    /**
     * clearReplacement
     *
     * Empties the pending replacement fields of one live method record. Call it inside the lock.
     *
     * @method The live method record.
     */
    private void function clearReplacement( required struct method ) {
        arguments.method.pendingSecret        = "";
        arguments.method.pendingKeyLabel      = "";
        arguments.method.pendingDestination   = "";
        arguments.method.pendingCodeHash      = "";
        arguments.method.pendingCodeExpiresAt = 0;
    }

    /**
     * findMethod
     *
     * Returns the live record of one method, or an empty struct. Call it inside the lock.
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    private struct function findMethod( required string userId, required string methodId ) {
        if ( !variables.users.keyExists( arguments.userId ) || !variables.users[ arguments.userId ].methods.keyExists( arguments.methodId ) ) {
            return {};
        }
        return variables.users[ arguments.userId ].methods[ arguments.methodId ];
    }

}
