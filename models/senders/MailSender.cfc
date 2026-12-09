/**
 * MailSender
 *
 * Emails a sign-in code through cbmailservices, which the `cblogin` module already requires.
 * It follows interfaces/ITwoFactorSender.cfc.
 *
 * cbmailservices is looked up only when an email is sent, so the module still loads in an
 * application without it.
 *
 * Settings used: `email.from` (empty uses cbmailservices' own default sender) and `issuer`
 * (in the subject). The body is the view `emails/code` in this module. Override it the
 * ColdBox way, by placing `views/modules/loginTwoFactor/emails/code.cfm` in your application.
 */
component singleton {

    property name="settings" inject="coldbox:moduleSettings:loginTwoFactor";
    property name="wirebox"  inject="wirebox";
    property name="renderer" inject="provider:coldbox:renderer";
    property name="log"      inject="logbox:logger:{this}";

    variables.MAIL_SERVICE = "MailService@cbmailservices";

    /**
     * send
     *
     * @user        The host's user object.
     * @methodId    "email".
     * @destination The email address.
     * @code        The code.
     */
    boolean function send( required any user, required string methodId, required string destination, required string code ) {
        var minutes = variables.settings.codeMinutes;
        var mailer  = variables.wirebox.getInstance( variables.MAIL_SERVICE );
        var fields  = {
            "to"      : arguments.destination,
            "subject" : buildSubject(),
            "type"    : "html",
            "body"    : variables.renderer.view(
                view   = "emails/code",
                module = "loginTwoFactor",
                args   = { "code" : arguments.code, "minutes" : minutes, "issuer" : variables.settings.issuer }
            )
        };

        // An empty `from` would replace cbmailservices' default sender with nothing.
        if ( len( variables.settings.email.from ) ) {
            fields[ "from" ] = variables.settings.email.from;
        }

        var result = mailer.send( mailer.newMail( argumentCollection = fields ) );

        if ( result.hasErrors() ) {
            variables.log.error( "loginTwoFactor: the sign-in code email could not be sent. #arrayToList( result.getResultMessages(), "; " )#" );
            return false;
        }
        return true;
    }

    /**
     * isReady
     *
     * True when cbmailservices is installed. It never throws.
     */
    boolean function isReady() {
        try {
            return variables.wirebox.containsInstance( variables.MAIL_SERVICE );
        } catch ( any e ) {
            return false;
        }
    }

    /**
     * buildSubject
     *
     * "Your <issuer> sign-in code", or "Your sign-in code" when `issuer` is empty.
     */
    string function buildSubject() {
        var issuer = trim( variables.settings.issuer );
        return len( issuer ) ? "Your #issuer# sign-in code" : "Your sign-in code";
    }

}
