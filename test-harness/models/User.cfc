/**
 * A dummy user for the harness.
 */
component implements="cblogin.interfaces.ILoginUser" accessors="true" {

    property name="id"                          default="";
    property name="emailAddress"                default="";
    property name="password"                    default="";
    property name="passwordResetKey"            default="";
    property name="passwordResetExpirationDate" default="";

    /**
     * init
     */
    User function init() {
        return this;
    }

    /**
     * isLoaded
     * True when this is a real user and not the empty "not found" object.
     */
    function isLoaded() {
        return len( getId() ) > 0;
    }

    /**
     * getUsername
     */
    string function getUsername() {
        return getEmailAddress();
    }

    /**
     * getDisplayName
     */
    string function getDisplayName() {
        return getUsername();
    }

    /**
     * canAuthenticate
     */
    boolean function canAuthenticate() {
        return true;
    }

    /**
     * isEmailVerified
     */
    boolean function isEmailVerified() {
        return true;
    }

    /**
     * createPasswordResetKey
     *
     * @expirationDate When the key stops working.
     */
    string function createPasswordResetKey( required date expirationDate ) {
        setPasswordResetKey( createUUID() );
        setPasswordResetExpirationDate( arguments.expirationDate );
        return getPasswordResetKey();
    }

    /**
     * isValidPasswordResetKey
     *
     * @key The key from the reset link.
     */
    boolean function isValidPasswordResetKey( required string key ) {
        return len( getPasswordResetKey() ) && compare( arguments.key, getPasswordResetKey() ) == 0 && getPasswordResetExpirationDate() > now();
    }

    /**
     * updatePassword
     *
     * @newPassword The new password.
     */
    void function updatePassword( required string newPassword ) {
        setPassword( arguments.newPassword );
        setPasswordResetKey( "" );
        setPasswordResetExpirationDate( "" );
    }

    /**
     * getId
     */
    function getId() {
        return variables.id;
    }

    /**
     * hasPermission
     *
     * @permission One or a list of permissions.
     */
    boolean function hasPermission( required permission ) {
        return true;
    }

    /**
     * hasRole
     *
     * @role One or a list of roles.
     */
    boolean function hasRole( required role ) {
        return true;
    }

}
