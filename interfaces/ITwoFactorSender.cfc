/**
 * ITwoFactorSender
 *
 * What a sender must do. A sender delivers a code the module has already created: it does
 * not create, store or check codes. Name yours in the `senders` setting (a WireBox name):
 *
 *     senders : { email : "MailSender@loginTwoFactor", sms : "MyVonageSender" }
 *
 * The module ships two:
 *
 *  - `MailSender@loginTwoFactor`: email through cbmailservices.
 *  - `TwilioSender@loginTwoFactor`: text messages through Twilio's message API.
 *
 * This file is documentation. The module never checks `implements`; it simply calls these
 * methods. Rules:
 *
 *  - Never log the code. Log the destination only masked, if at all.
 *  - Return false (or throw) when the message could not be handed over. The module logs it
 *    and tells the user the code could not be sent. The send still counts toward the user's
 *    send limit.
 */
interface {

    /**
     * send
     *
     * Delivers one code. Returns true when the message was accepted for delivery.
     *
     * @user        The host's user object.
     * @methodId    "email", "sms", or "email-proof" for the code that confirms a user before
     *              required set-up at login (sent by the `senders.email` sender).
     * @destination The email address, or the phone number in E.164 form ("+14155550123").
     * @code        The 6-digit code.
     */
    boolean function send( required any user, required string methodId, required string destination, required string code );

    /**
     * isReady
     *
     * OPTIONAL. Returns true when the sender is configured well enough to send, for example
     * when its credentials are set. The module calls it, when it exists, before offering
     * set-up and before counting a send. It must not throw. Leave it out and the sender is
     * always taken as ready.
     */
    boolean function isReady();

}
