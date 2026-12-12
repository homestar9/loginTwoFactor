/**
 * SqlTwoFactorStorage
 *
 * Keeps two-factor data in three database tables with plain queryExecute(). No dependencies.
 * This is the default storage. It follows interfaces/ITwoFactorStorage.cfc.
 *
 * Create the tables with install/schema/sqlserver.sql. The statements here are tested on
 * Microsoft SQL Server. They use standard SQL, but two of them (registerAttempt and
 * registerSend) rely on every value in an UPDATE's SET list being read BEFORE the row
 * changes, which is the SQL standard and what SQL Server does. The two replacement swaps
 * (consumeReplacementCode and confirmReplacementSecret) rely on it too. MySQL and MariaDB do
 * not: on those, write your own storage.
 *
 * Each named parameter appears once in its statement. Where a value is needed twice it is
 * bound twice under two names (`userId` and `sameUserId`), because engines differ on
 * repeated names.
 *
 * Settings used: `tablePrefix` (default "twoFactor") and `datasource` (empty = the
 * application's default datasource).
 *
 * How the "atomic" methods work: each is one UPDATE whose WHERE clause holds the condition.
 * The database decides which of two competing requests changes the row, and the number of
 * rows changed tells this component whether it won.
 */
component singleton {

    property name="settings" inject="coldbox:moduleSettings:loginTwoFactor";

    /**
     * getUser
     *
     * @userId The user's id.
     */
    struct function getUser( required string userId ) {
        var users = queryExecute(
            "SELECT failedCount, lockedUntil FROM #tableName( "User" )# WHERE userId = :userId",
            { userId : stringParam( arguments.userId ) },
            options( { returntype : "array" } )
        );

        if ( !users.len() ) {
            return {};
        }

        var methodRows = queryExecute(
            "SELECT methodId, secret, keyLabel, lastStep, confirmedAt, destination, pendingSecret, pendingKeyLabel, pendingDestination
             FROM #tableName( "Method" )# WHERE userId = :userId",
            { userId : stringParam( arguments.userId ) },
            options( { returntype : "array" } )
        );
        var methods = {};
        for ( var row in methodRows ) {
            methods[ row.methodId ] = {
                "secret"      : isNull( row.secret ) ? "" : row.secret,
                "keyLabel"    : isNull( row.keyLabel ) ? "" : row.keyLabel,
                "lastStep"    : row.lastStep,
                "confirmedAt" : row.confirmedAt,
                "destination"        : isNull( row.destination ) ? "" : row.destination,
                "pendingSecret"      : isNull( row.pendingSecret ) ? "" : row.pendingSecret,
                "pendingKeyLabel"    : isNull( row.pendingKeyLabel ) ? "" : row.pendingKeyLabel,
                "pendingDestination" : isNull( row.pendingDestination ) ? "" : row.pendingDestination
            };
        }

        var unused = queryExecute(
            "SELECT COUNT(*) AS total FROM #tableName( "RecoveryCode" )# WHERE userId = :userId AND usedAt = 0",
            { userId : stringParam( arguments.userId ) },
            options( { returntype : "array" } )
        );

        return {
            "failedCount"            : users[ 1 ].failedCount,
            "lockedUntil"            : users[ 1 ].lockedUntil,
            "methods"                : methods,
            "recoveryCodesRemaining" : unused[ 1 ].total
        };
    }

    /**
     * savePendingMethod
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @secret      The encrypted secret, or "" (stored as NULL).
     * @keyLabel    Which encryption key encrypted it, or "" (stored as NULL).
     * @now         The current time.
     * @destination The address or number codes are sent to, or "" (stored as NULL).
     */
    void function savePendingMethod(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required numeric now,
        string destination = ""
    ) {
        // Create the user's row when it is missing.
        queryExecute(
            "INSERT INTO #tableName( "User" )# ( userId, failedCount, lockedUntil )
             SELECT :userId, 0, 0
             WHERE NOT EXISTS ( SELECT 1 FROM #tableName( "User" )# WHERE userId = :sameUserId )",
            { userId : stringParam( arguments.userId ), sameUserId : stringParam( arguments.userId ) },
            options()
        );

        // Replace an unfinished attempt, and forget any code sent for it. `confirmedAt = 0`
        // keeps a confirmed method safe.
        var replaced = change(
            "UPDATE #tableName( "Method" )#
             SET secret = :secret, keyLabel = :keyLabel, destination = :destination, lastStep = 0, createdAt = :now,
                 codeHash = NULL, codeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt = 0",
            {
                secret      : optionalStringParam( arguments.secret ),
                keyLabel    : optionalStringParam( arguments.keyLabel ),
                destination : optionalStringParam( arguments.destination ),
                now         : numberParam( arguments.now ),
                userId      : stringParam( arguments.userId ),
                methodId    : stringParam( arguments.methodId )
            }
        );

        if ( replaced ) {
            return;
        }

        // Otherwise add it, unless the method exists (which now can only mean "confirmed").
        queryExecute(
            "INSERT INTO #tableName( "Method" )# ( userId, methodId, secret, keyLabel, destination, lastStep, confirmedAt, createdAt, codeExpiresAt )
             SELECT :userId, :methodId, :secret, :keyLabel, :destination, 0, 0, :now, 0
             WHERE NOT EXISTS ( SELECT 1 FROM #tableName( "Method" )# WHERE userId = :sameUserId AND methodId = :sameMethodId )",
            {
                userId       : stringParam( arguments.userId ),
                methodId     : stringParam( arguments.methodId ),
                secret       : optionalStringParam( arguments.secret ),
                keyLabel     : optionalStringParam( arguments.keyLabel ),
                destination  : optionalStringParam( arguments.destination ),
                now          : numberParam( arguments.now ),
                sameUserId   : stringParam( arguments.userId ),
                sameMethodId : stringParam( arguments.methodId )
            },
            options()
        );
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
        return change(
            "UPDATE #tableName( "Method" )#
             SET confirmedAt = :now, lastStep = :step
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt = 0",
            {
                now      : numberParam( arguments.now ),
                step     : numberParam( arguments.step ),
                userId   : stringParam( arguments.userId ),
                methodId : stringParam( arguments.methodId )
            }
        ) == 1;
    }

    /**
     * deleteMethod
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function deleteMethod( required string userId, required string methodId ) {
        queryExecute(
            "DELETE FROM #tableName( "Method" )# WHERE userId = :userId AND methodId = :methodId",
            { userId : stringParam( arguments.userId ), methodId : stringParam( arguments.methodId ) },
            options()
        );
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
        // Both uses of failedCount on the right read the value from BEFORE this statement.
        return change(
            "UPDATE #tableName( "User" )#
             SET failedCount = failedCount + 1,
                 lockedUntil = CASE WHEN failedCount + 1 >= :maxFailures THEN :lockUntil ELSE lockedUntil END
             WHERE userId = :userId AND lockedUntil <= :now",
            {
                maxFailures : numberParam( arguments.maxFailures ),
                lockUntil   : numberParam( arguments.lockUntil ),
                userId      : stringParam( arguments.userId ),
                now         : numberParam( arguments.now )
            }
        ) == 1;
    }

    /**
     * clearFailures
     *
     * @userId The user's id.
     */
    void function clearFailures( required string userId ) {
        queryExecute(
            "UPDATE #tableName( "User" )# SET failedCount = 0, lockedUntil = 0 WHERE userId = :userId",
            { userId : stringParam( arguments.userId ) },
            options()
        );
    }

    /**
     * advanceStep
     *
     * @userId   The user's id.
     * @methodId The method.
     * @step     The step of the accepted code.
     */
    boolean function advanceStep( required string userId, required string methodId, required numeric step ) {
        return change(
            "UPDATE #tableName( "Method" )#
             SET lastStep = :step
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt > 0 AND lastStep < :sameStep",
            {
                step     : numberParam( arguments.step ),
                userId   : stringParam( arguments.userId ),
                methodId : stringParam( arguments.methodId ),
                sameStep : numberParam( arguments.step )
            }
        ) == 1;
    }

    /**
     * replaceRecoveryCodes
     *
     * @userId The user's id.
     * @hashes The hashes of the new codes.
     * @now    The current time.
     */
    void function replaceRecoveryCodes( required string userId, required array hashes, required numeric now ) {
        queryExecute(
            "DELETE FROM #tableName( "RecoveryCode" )# WHERE userId = :userId",
            { userId : stringParam( arguments.userId ) },
            options()
        );

        for ( var hash in arguments.hashes ) {
            queryExecute(
                "INSERT INTO #tableName( "RecoveryCode" )# ( userId, codeHash, createdAt, usedAt ) VALUES ( :userId, :codeHash, :now, 0 )",
                {
                    userId   : stringParam( arguments.userId ),
                    codeHash : stringParam( hash ),
                    now      : numberParam( arguments.now )
                },
                options()
            );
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
        return change(
            "UPDATE #tableName( "RecoveryCode" )#
             SET usedAt = :now
             WHERE userId = :userId AND codeHash = :codeHash AND usedAt = 0",
            {
                now      : numberParam( arguments.now ),
                userId   : stringParam( arguments.userId ),
                codeHash : stringParam( arguments.hash )
            }
        ) == 1;
    }

    /**
     * deleteUser
     *
     * @userId The user's id.
     */
    void function deleteUser( required string userId ) {
        // Methods first: once they are gone the user is no longer asked for a code, so a
        // failure part-way never leaves a half-working second step behind.
        var tables = [ "Method", "RecoveryCode" ];
        for ( var name in tables ) {
            queryExecute(
                "DELETE FROM #tableName( name )# WHERE userId = :userId",
                { userId : stringParam( arguments.userId ) },
                options()
            );
        }

        // The user row stays with its send count, so turning a method off and on cannot
        // reset the send limit.
        clearFailures( arguments.userId );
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
        queryExecute(
            "UPDATE #tableName( "Method" )# SET codeHash = :codeHash, codeExpiresAt = :expiresAt WHERE userId = :userId AND methodId = :methodId",
            {
                codeHash  : stringParam( arguments.codeHash ),
                expiresAt : numberParam( arguments.expiresAt ),
                userId    : stringParam( arguments.userId ),
                methodId  : stringParam( arguments.methodId )
            },
            options()
        );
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
        // The confirmation condition is fixed text, never a value from outside.
        var state = arguments.confirmed ? "confirmedAt > 0" : "confirmedAt = 0";
        return change(
            "UPDATE #tableName( "Method" )#
             SET codeHash = NULL, codeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId AND #state#
               AND codeHash = :codeHash AND codeExpiresAt > :now",
            {
                userId   : stringParam( arguments.userId ),
                methodId : stringParam( arguments.methodId ),
                codeHash : stringParam( arguments.codeHash ),
                now      : numberParam( arguments.now )
            }
        ) == 1;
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
        // Every sendCount and sendWindowStart on the right reads the value from BEFORE this
        // statement. The cutoff is bound three times because each name is used once.
        return change(
            "UPDATE #tableName( "User" )#
             SET sendCount       = CASE WHEN sendWindowStart <= :cutoff THEN 1 ELSE sendCount + 1 END,
                 sendWindowStart = CASE WHEN sendWindowStart <= :cutoff2 THEN :now ELSE sendWindowStart END
             WHERE userId = :userId AND ( sendWindowStart <= :cutoff3 OR sendCount < :maxSends )",
            {
                cutoff   : numberParam( arguments.windowCutoff ),
                cutoff2  : numberParam( arguments.windowCutoff ),
                now      : numberParam( arguments.now ),
                userId   : stringParam( arguments.userId ),
                cutoff3  : numberParam( arguments.windowCutoff ),
                maxSends : numberParam( arguments.maxSends )
            }
        ) == 1;
    }

    /**
     * savePendingReplacement
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @secret      The new encrypted secret, or "" (stored as NULL).
     * @keyLabel    Which encryption key encrypted it, or "" (stored as NULL).
     * @destination The new address or number, or "" (stored as NULL).
     */
    void function savePendingReplacement(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required string destination
    ) {
        // `confirmedAt > 0`: only a confirmed method can be replaced. The code sent for an
        // earlier replacement is forgotten, so it cannot confirm this one.
        queryExecute(
            "UPDATE #tableName( "Method" )#
             SET pendingSecret = :secret, pendingKeyLabel = :keyLabel, pendingDestination = :destination,
                 pendingCodeHash = NULL, pendingCodeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt > 0",
            {
                secret      : optionalStringParam( arguments.secret ),
                keyLabel    : optionalStringParam( arguments.keyLabel ),
                destination : optionalStringParam( arguments.destination ),
                userId      : stringParam( arguments.userId ),
                methodId    : stringParam( arguments.methodId )
            },
            options()
        );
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
        queryExecute(
            "UPDATE #tableName( "Method" )#
             SET pendingCodeHash = :codeHash, pendingCodeExpiresAt = :expiresAt
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt > 0 AND pendingDestination IS NOT NULL",
            {
                codeHash  : stringParam( arguments.codeHash ),
                expiresAt : numberParam( arguments.expiresAt ),
                userId    : stringParam( arguments.userId ),
                methodId  : stringParam( arguments.methodId )
            },
            options()
        );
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
        // `destination = pendingDestination` reads the value from BEFORE this statement, in
        // the same row the code was checked against.
        return change(
            "UPDATE #tableName( "Method" )#
             SET destination = pendingDestination, codeHash = NULL, codeExpiresAt = 0,
                 pendingSecret = NULL, pendingKeyLabel = NULL, pendingDestination = NULL,
                 pendingCodeHash = NULL, pendingCodeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt > 0
               AND pendingCodeHash = :codeHash AND pendingCodeExpiresAt > :now",
            {
                userId   : stringParam( arguments.userId ),
                methodId : stringParam( arguments.methodId ),
                codeHash : stringParam( arguments.codeHash ),
                now      : numberParam( arguments.now )
            }
        ) == 1;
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
        return change(
            "UPDATE #tableName( "Method" )#
             SET secret = pendingSecret, keyLabel = pendingKeyLabel, lastStep = :step,
                 pendingSecret = NULL, pendingKeyLabel = NULL, pendingDestination = NULL,
                 pendingCodeHash = NULL, pendingCodeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId AND confirmedAt > 0
               AND pendingSecret = :pendingSecret",
            {
                step          : numberParam( arguments.step ),
                userId        : stringParam( arguments.userId ),
                methodId      : stringParam( arguments.methodId ),
                pendingSecret : stringParam( arguments.pendingSecret )
            }
        ) == 1;
    }

    /**
     * clearPendingReplacement
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function clearPendingReplacement( required string userId, required string methodId ) {
        queryExecute(
            "UPDATE #tableName( "Method" )#
             SET pendingSecret = NULL, pendingKeyLabel = NULL, pendingDestination = NULL,
                 pendingCodeHash = NULL, pendingCodeExpiresAt = 0
             WHERE userId = :userId AND methodId = :methodId",
            {
                userId   : stringParam( arguments.userId ),
                methodId : stringParam( arguments.methodId )
            },
            options()
        );
    }

    /**
     * countSecretsByKey
     */
    struct function countSecretsByKey() {
        var rows = queryExecute(
            "SELECT keyLabel, COUNT(*) AS total FROM #tableName( "Method" )# WHERE secret IS NOT NULL GROUP BY keyLabel",
            {},
            options( { returntype : "array" } )
        );
        var counts = {};
        for ( var row in rows ) {
            counts[ row.keyLabel ] = row.total;
        }
        return counts;
    }

    /**
     * getSecretsByKey
     *
     * @keyLabel The key's label.
     * @max      The most rows to return.
     */
    array function getSecretsByKey( required string keyLabel, required numeric max ) {
        // `maxrows` limits the result without TOP or LIMIT, which differ between databases.
        var rows = queryExecute(
            "SELECT userId, methodId, secret, keyLabel FROM #tableName( "Method" )# WHERE keyLabel = :keyLabel AND secret IS NOT NULL ORDER BY userId, methodId",
            { keyLabel : stringParam( arguments.keyLabel ) },
            options( { returntype : "array", maxrows : arguments.max } )
        );
        var result = [];
        for ( var row in rows ) {
            result.append( {
                "userId"   : row.userId,
                "methodId" : row.methodId,
                "secret"   : row.secret,
                "keyLabel" : row.keyLabel
            } );
        }
        return result;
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
        return change(
            "UPDATE #tableName( "Method" )#
             SET secret = :newSecret, keyLabel = :newKeyLabel
             WHERE userId = :userId AND methodId = :methodId AND secret = :oldSecret",
            {
                newSecret   : stringParam( arguments.newSecret ),
                newKeyLabel : stringParam( arguments.newKeyLabel ),
                userId      : stringParam( arguments.userId ),
                methodId    : stringParam( arguments.methodId ),
                oldSecret   : stringParam( arguments.oldSecret )
            }
        ) == 1;
    }

    /**
     * change
     *
     * Runs an UPDATE and returns how many rows it changed.
     *
     * Throws `loginTwoFactor.StorageProblem` when the engine does not report the number.
     * Guessing is not an option: the number is what makes a code single use and the
     * lockout hold, so without it the only safe answer is to stop.
     *
     * @sql    The statement.
     * @params Its parameters.
     */
    private numeric function change( required string sql, required struct params ) {
        var changed = {};
        queryExecute( arguments.sql, arguments.params, options( { result : "local.changed" } ) );

        if ( !structKeyExists( local.changed, "recordCount" ) ) {
            throw(
                type    = "loginTwoFactor.StorageProblem",
                message = "The database driver did not report how many rows an UPDATE changed, so SqlTwoFactorStorage cannot work safely with it."
            );
        }

        return local.changed.recordCount;
    }

    /**
     * tableName
     *
     * Returns a full table name: the `tablePrefix` setting followed by the given suffix.
     *
     * The name goes straight into the SQL, because a table name cannot be a query
     * parameter, so the prefix may hold only letters, digits, underscores and dots.
     * Anything else throws `loginTwoFactor.InvalidConfiguration`.
     *
     * @suffix "User", "Method" or "RecoveryCode".
     */
    private string function tableName( required string suffix ) {
        var prefix = variables.settings.tablePrefix;
        if ( !reFind( "^[A-Za-z0-9_.]+$", prefix ) ) {
            throw(
                type    = "loginTwoFactor.InvalidConfiguration",
                message = "The loginTwoFactor tablePrefix setting may contain only letters, digits, underscores and dots."
            );
        }
        return prefix & arguments.suffix;
    }

    /**
     * options
     *
     * Returns the query options: the `datasource` setting when one is set, plus any extras.
     * A new struct on every call, read from the settings every time, so a changed setting
     * takes effect at once.
     *
     * @extra More options to include.
     */
    private struct function options( struct extra = {} ) {
        var result = {};
        if ( len( variables.settings.datasource ) ) {
            result.datasource = variables.settings.datasource;
        }
        result.append( arguments.extra );
        return result;
    }

    /**
     * stringParam
     *
     * @value The value to bind as text.
     */
    private struct function stringParam( required string value ) {
        return { "value" : arguments.value, "cfsqltype" : "varchar" };
    }

    /**
     * optionalStringParam
     *
     * Binds text, or NULL when the text is empty. A method without a secret must store NULL,
     * or `secret IS NOT NULL` would count it as a secret.
     *
     * @value The value to bind.
     */
    private struct function optionalStringParam( required string value ) {
        return { "value" : arguments.value, "cfsqltype" : "varchar", "null" : !len( arguments.value ) };
    }

    /**
     * numberParam
     *
     * @value The value to bind as a whole number.
     */
    private struct function numberParam( required numeric value ) {
        return { "value" : arguments.value, "cfsqltype" : "bigint" };
    }

}
