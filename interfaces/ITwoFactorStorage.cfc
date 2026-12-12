/**
 * ITwoFactorStorage
 *
 * What a storage must do. Point the module at yours with the `storage` setting (a WireBox name).
 *
 * The module ships two:
 *
 *  - `SqlTwoFactorStorage@loginTwoFactor` (models/storage/SqlTwoFactorStorage.cfc). The default.
 *    Plain queryExecute(), no dependencies. Table definitions are in install/schema/.
 *  - `MemoryTwoFactorStorage@loginTwoFactor` (models/storage/MemoryTwoFactorStorage.cfc).
 *    Everything is lost on restart. Tests and local trials only. It is also the shortest
 *    complete implementation, so read it first when writing your own.
 *
 * This file is documentation. The module never checks `implements`; it simply calls these
 * methods. To prove your storage behaves, copy ITwoFactorStorageComplianceTest.cfc into
 * your own tests. It is in the module's GitHub repository under
 * test-harness/tests/resources/ (the installed package leaves the test harness out).
 *
 * Rules the module keeps, so a storage can rely on them:
 *
 *  - Only plain values cross this interface: strings, whole numbers, arrays and structs of
 *    those. Secrets arrive already encrypted, and recovery codes and sent codes already hashed.
 *  - Every time is a whole number of seconds since 1970-01-01 UTC, and 0 means "not set".
 *    The module supplies `now`; a storage never reads the clock.
 *  - `userId` is a string of at most 100 characters and is never empty.
 *
 * ONE RULE A STORAGE MUST KEEP. The nine methods that return a boolean (confirmMethod,
 * registerAttempt, advanceStep, consumeRecoveryCode, updateSecret, consumeCode, registerSend,
 * consumeReplacementCode, confirmReplacementSecret) answer "did I make this change?". Each must test its condition and make its change as ONE atomic step, for example
 * a single `UPDATE ... WHERE <condition>` whose affected-row count is the answer. Do not
 * load the record, check it in code and save it back: two requests arriving together would
 * both pass the check. That would let a code be used twice, or let a burst of guesses get
 * past the lockout. With an ORM or query builder, use its "update where" call and read the
 * number of rows it changed.
 *
 * UPGRADING FROM 0.2 OR EARLIER. Version 0.3.0 added emailed and texted codes. A storage
 * written for 0.2 keeps working for authenticator apps and recovery codes. Before switching
 * on `methods.email` or `methods.sms`, add saveCode(), consumeCode() and registerSend(), the
 * `destination` argument of savePendingMethod() and the changed deleteUser(), and pass the
 * compliance test.
 *
 * UPGRADING FROM 0.3. Replacing a confirmed method (TwoFactorService.beginReplacement())
 * added savePendingReplacement(), saveReplacementCode(), consumeReplacementCode() and
 * confirmReplacementSecret(), and three fields in getUser(). A storage written for 0.3 keeps
 * working for everything else; add them before offering replacement.
 */
interface {

    /**
     * getUser
     *
     * Returns everything stored for one user, or an EMPTY struct when there is nothing.
     *
     * {
     *     failedCount            : wrong codes since the last correct one,
     *     lockedUntil            : the user is locked until this time (0 = not locked),
     *     methods                : { "<methodId>" : {
 *         secret, keyLabel, lastStep, confirmedAt, destination,
 *         pendingSecret, pendingKeyLabel, pendingDestination
 *     } },
     *     recoveryCodesRemaining : how many unused recovery codes the user has
     * }
     *
     * `confirmedAt` is 0 for a method whose set-up was started but not finished. `secret` and
     * `keyLabel` are "" for a method without a secret (email, SMS), and `destination` is ""
     * for a method that sends nothing (an authenticator app). Never return the code hash or
     * its expiry: nothing outside consumeCode() needs them.
     *
     * The three `pending...` fields hold a replacement started with savePendingReplacement()
     * and not yet confirmed, each "" when there is none. Never return the replacement code's
     * hash or expiry either.
     *
     * After deleteUser() a user may still have a record, with no methods.
     *
     * @userId The user's id.
     */
    struct function getUser( required string userId );

    /**
     * savePendingMethod
     *
     * Stores a method whose set-up has started. Creates the user's record when there is
     * none. Replaces an earlier unfinished attempt for the same method, and clears any code
     * sent for that attempt, so a code sent to an old address cannot confirm a new one. MUST
     * leave a confirmed method untouched.
     *
     * @userId      The user's id.
     * @methodId    The method, such as "totp" or "sms".
     * @secret      The encrypted secret, or "" for a method without one.
     * @keyLabel    Which encryption key encrypted it, or "".
     * @now         The current time.
     * @destination The email address or phone number codes are sent to, or "".
     */
    void function savePendingMethod(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required numeric now,
        string destination
    );

    /**
     * confirmMethod
     *
     * Marks an unfinished method as confirmed and records the step of the code that
     * confirmed it. Returns true only when this call confirmed it; false when there is no
     * such method or it was already confirmed. Atomic (see the rule above).
     *
     * @userId   The user's id.
     * @methodId The method.
     * @step     The 30-second step of the code used, so the same code cannot log in afterwards.
     * @now      The current time.
     */
    boolean function confirmMethod( required string userId, required string methodId, required numeric step, required numeric now );

    /**
     * deleteMethod
     *
     * Removes one method, confirmed or not. Does nothing when it does not exist.
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function deleteMethod( required string userId, required string methodId );

    /**
     * registerAttempt
     *
     * Called BEFORE a code is checked. In one atomic step:
     *
     *  - when the user is locked (`lockedUntil` is later than `now`), or has no record,
     *    change nothing and return false;
     *  - otherwise add 1 to `failedCount`, set `lockedUntil` to `lockUntil` when the new
     *    count is `maxFailures` or more, and return true.
     *
     * The count is not reset when a lock runs out. Only clearFailures() resets it.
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
    );

    /**
     * clearFailures
     *
     * Sets `failedCount` and `lockedUntil` back to 0. Called after a correct code.
     *
     * @userId The user's id.
     */
    void function clearFailures( required string userId );

    /**
     * advanceStep
     *
     * Records that the authenticator code for `step` was used. Returns true only when the
     * method is confirmed and `step` is later than the last step recorded; false means the
     * code was already used. Atomic (see the rule above).
     *
     * @userId   The user's id.
     * @methodId The method.
     * @step     The 30-second step of the accepted code.
     */
    boolean function advanceStep( required string userId, required string methodId, required numeric step );

    /**
     * replaceRecoveryCodes
     *
     * Deletes all of the user's recovery codes and stores the new ones. An empty array
     * just deletes.
     *
     * @userId The user's id.
     * @hashes The SHA-256 hashes of the new codes.
     * @now    The current time.
     */
    void function replaceRecoveryCodes( required string userId, required array hashes, required numeric now );

    /**
     * consumeRecoveryCode
     *
     * Marks one unused recovery code as used. Returns true only when this call used it;
     * false when the user has no such code or it was already used. Atomic (see the rule above).
     *
     * @userId The user's id.
     * @hash   The SHA-256 hash of the submitted code.
     * @now    The current time.
     */
    boolean function consumeRecoveryCode( required string userId, required string hash, required numeric now );

    /**
     * saveCode
     *
     * Stores the hash of a code just sent for one method, with its expiry. Replaces any code
     * sent before, so only the newest code works. Works on a pending or a confirmed method,
     * and does nothing when the method does not exist.
     *
     * @userId    The user's id.
     * @methodId  The method, such as "sms".
     * @codeHash  The SHA-256 hash of the code.
     * @expiresAt When the code stops working.
     */
    void function saveCode( required string userId, required string methodId, required string codeHash, required numeric expiresAt );

    /**
     * consumeCode
     *
     * Uses up the code stored by saveCode(). Returns true only when this call used it: the
     * method exists, it is confirmed when `confirmed` is true and pending when it is false,
     * the hash matches, and the code has not expired (its expiry is later than `now`). The
     * code is then cleared, so it works once. Atomic (see the rule above).
     *
     * @userId    The user's id.
     * @methodId  The method.
     * @codeHash  The SHA-256 hash of the submitted code.
     * @now       The current time.
     * @confirmed True at login (the method must be confirmed); false at set-up (it must be pending).
     */
    boolean function consumeCode(
        required string userId,
        required string methodId,
        required string codeHash,
        required numeric now,
        required boolean confirmed
    );

    /**
     * registerSend
     *
     * Called BEFORE a code is sent. Counts sends per user in a fixed window. In one atomic step:
     *
     *  - when the user has no record, change nothing and return false;
     *  - when the window started at or before `windowCutoff`, start a new window at `now`
     *    with a count of 1 and return true;
     *  - otherwise, when the count is below `maxSends`, add 1 and return true;
     *  - otherwise change nothing and return false.
     *
     * @userId       The user's id.
     * @maxSends     The most sends allowed in one window.
     * @now          The current time.
     * @windowCutoff A window that started at or before this time is over.
     */
    boolean function registerSend(
        required string userId,
        required numeric maxSends,
        required numeric now,
        required numeric windowCutoff
    );

    /**
     * deleteUser
     *
     * Removes the user's two-factor data: methods, recovery codes, failures and lock. It KEEPS
     * the send count, so a user cannot reset the send limit by turning a method off and on.
     *
     * @userId The user's id.
     */
    void function deleteUser( required string userId );

    /**
     * savePendingReplacement
     *
     * Stores a new secret or destination beside a CONFIRMED method, to be swapped in once a
     * code proves it. Replaces an earlier unfinished replacement and clears any code sent
     * for it. Leaves the confirmed secret, destination, login code and step untouched, so the
     * method keeps working at login. Does nothing when the method is missing or pending.
     *
     * @userId      The user's id.
     * @methodId    The method.
     * @secret      The new encrypted secret, or "" for a method without one.
     * @keyLabel    Which encryption key encrypted it, or "".
     * @destination The new email address or phone number, or "".
     */
    void function savePendingReplacement(
        required string userId,
        required string methodId,
        required string secret,
        required string keyLabel,
        required string destination
    );

    /**
     * saveReplacementCode
     *
     * Stores the hash of a code just sent to a replacement's new destination, with its
     * expiry. Replaces any replacement code sent before. Kept apart from the login code of
     * saveCode(): a code sent to the new destination must never log in on the old one. Does
     * nothing when the method is not confirmed or has no pending destination.
     *
     * @userId    The user's id.
     * @methodId  The method.
     * @codeHash  The SHA-256 hash of the code.
     * @expiresAt When the code stops working.
     */
    void function saveReplacementCode( required string userId, required string methodId, required string codeHash, required numeric expiresAt );

    /**
     * consumeReplacementCode
     *
     * Finishes a replacement of a sent method. Returns true only when this call did it: the
     * method is confirmed, the hash matches the code stored by saveReplacementCode(), and the
     * code has not expired. In the same atomic step it moves the pending destination into
     * `destination`, clears the login code and clears every pending field. The destination
     * swapped in is therefore always the one the code was sent to. Atomic (see the rule above).
     *
     * @userId   The user's id.
     * @methodId The method.
     * @codeHash The SHA-256 hash of the submitted code.
     * @now      The current time.
     */
    boolean function consumeReplacementCode(
        required string userId,
        required string methodId,
        required string codeHash,
        required numeric now
    );

    /**
     * confirmReplacementSecret
     *
     * Finishes a replacement of an authenticator. Returns true only when this call did it:
     * the method is confirmed and its pending secret is still `pendingSecret`, the value the
     * module decrypted and checked the code against. In the same atomic step it moves the
     * pending secret and key label into `secret` and `keyLabel`, sets `lastStep` to `step` and
     * clears every pending field. Atomic (see the rule above).
     *
     * @userId        The user's id.
     * @methodId      The method.
     * @pendingSecret The pending secret that was read.
     * @step          The 30-second step of the code used, so it cannot log in afterwards.
     */
    boolean function confirmReplacementSecret(
        required string userId,
        required string methodId,
        required string pendingSecret,
        required numeric step
    );

    /**
     * clearPendingReplacement
     *
     * Abandons a replacement started with savePendingReplacement(): empties every pending
     * field (secret, key label, destination, code and its expiry) of the method. The
     * confirmed secret, destination, login code and step are left untouched, so the method
     * keeps working at login exactly as before. Does nothing when nothing is pending or the
     * method is missing.
     *
     * Added in 0.5.0. A storage written for an earlier version lacks it, and only the cancel
     * call (TwoFactorService.cancelReplacement()) needs it.
     *
     * @userId   The user's id.
     * @methodId The method.
     */
    void function clearPendingReplacement( required string userId, required string methodId );

    /**
     * countSecretsByKey
     *
     * Returns how many stored secrets each encryption key protects: `{ "<keyLabel>" : count }`.
     * Methods without a secret are not counted.
     */
    struct function countSecretsByKey();

    /**
     * getSecretsByKey
     *
     * Returns up to `max` stored secrets encrypted with one key, as an array of
     * `{ userId, methodId, secret, keyLabel }`. Used to move secrets to a new key.
     *
     * @keyLabel The key's label.
     * @max      The most rows to return.
     */
    array function getSecretsByKey( required string keyLabel, required numeric max );

    /**
     * updateSecret
     *
     * Replaces a stored secret with the same secret encrypted under another key. Returns
     * true only when the stored value was still `oldSecret`. Atomic (see the rule above).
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
    );

}
