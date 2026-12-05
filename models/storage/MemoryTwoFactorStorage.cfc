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

            return {
                "failedCount"            : record.failedCount,
                "lockedUntil"            : record.lockedUntil,
                "methods"                : duplicate( record.methods ),
                "recoveryCodesRemaining" : remaining
            };
        }
    }

    /**
     * savePendingMethod
     *
     * @userId   The user's id.
     * @methodId The method.
     * @secret   The encrypted secret.
     * @keyLabel Which encryption key encrypted it.
     * @now      The current time.
     */
    void function savePendingMethod(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required numeric now
    ) {
        lock name="loginTwoFactor-memory-storage" type="exclusive" timeout="10" {
            if ( !variables.users.keyExists( arguments.userId ) ) {
                variables.users[ arguments.userId ] = { "failedCount" : 0, "lockedUntil" : 0, "methods" : {}, "recoveryCodes" : {} };
            }

            var methods = variables.users[ arguments.userId ].methods;
            if ( methods.keyExists( arguments.methodId ) && methods[ arguments.methodId ].confirmedAt > 0 ) {
                return;
            }

            methods[ arguments.methodId ] = {
                "secret"      : arguments.secret,
                "keyLabel"    : arguments.keyLabel,
                "lastStep"    : 0,
                "confirmedAt" : 0
            };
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
            variables.users.delete( arguments.userId );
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
                    if ( methods[ methodId ].keyLabel == arguments.keyLabel && rows.len() < arguments.max ) {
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
