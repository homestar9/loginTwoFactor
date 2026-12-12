/**
 * ITwoFactorEnrolmentPolicy
 *
 * The host's answer to "must this user set up two-factor login before the login ends?",
 * for cblogin's required set-up at login. Name yours in the `enrolmentPolicy` setting
 * (a WireBox name):
 *
 *     moduleSettings.loginTwoFactor.enrolmentPolicy = "TwoFactorPolicy"
 *
 * The provider's requiresEnrolment() asks it only for a user with no confirmed method. A
 * user who has set up a method is never sent back to set-up.
 *
 * This file is documentation. The module never checks `implements`; it simply calls these
 * methods. Rules:
 *
 *  - mustEnrol() returns a real true or false. Anything else refuses the login.
 *  - mustEnrol() THROWS when it cannot tell, for example when its database is down.
 *    Answering false then would log the user in on the password alone.
 *  - emailOf() returns the address stored on the account. Never take it from a form: the
 *    proof code exists to show the person can read the account's own mailbox.
 */
interface {

    /**
     * mustEnrol
     *
     * True when this user must set up a two-factor method before they can log in.
     *
     * @user The host's user object.
     */
    boolean function mustEnrol( required any user );

    /**
     * emailOf
     *
     * The email address stored on the user's account. The proof code is sent there.
     *
     * @user The host's user object.
     */
    string function emailOf( required any user );

}
