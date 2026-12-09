/**
 * Runs login's provider compliance test with a DELIVERED method listed first: the enrolled
 * user has only a text message method, so the send-cap spec runs too. Memory storage.
 *
 * Only the helpers change. Everything from `function run()` down comes from the copied file.
 */
component extends="tests.resources.ITwoFactorProviderComplianceTest" {

    /**
     * getSubject
     * Returns the provider on a fresh service whose enrolled user has only "sms". The enrol
     * helper moves the clock past the send window, so getSendCap() sends are all available.
     */
    private any function getSubject() {
        variables.clock       = { now : T0 };
        variables.sentStorage = buildStorage();

        var service = buildService( variables.sentStorage, variables.clock );
        enableSentMethods( service );
        service.resetUser( getEnrolledUser() );
        service.resetUser( getUnenrolledUser() );
        variables.enrolled = enrolSent( service, getEnrolledUser(), variables.clock, "sms", "+14155550142" );
        variables.service  = service;

        var provider = new root.models.CompliantProvider();
        provider.setService( service );
        return provider;
    }

    /**
     * getValidCode
     * Returns a code `verifyCode()` accepts right now: an unused recovery code, or a code
     * planted straight into the storage. Planting, not sending, keeps the send count out of
     * it, and gives the lockout spec a code that is valid, so only the lock can refuse it.
     *
     * @subject  The provider under test.
     * @user     The enrolled user.
     * @methodId The method the code is for.
     */
    private string function getValidCode( required any subject, required any user, required string methodId ) {
        if ( arguments.methodId == "recovery" ) {
            return variables.enrolled.recoveryCodes[ 1 ];
        }
        return plantCode( variables.sentStorage, variables.service.idOf( arguments.user ), arguments.methodId, variables.clock );
    }

}
