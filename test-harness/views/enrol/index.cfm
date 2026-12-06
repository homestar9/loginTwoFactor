<cfoutput>
<h2>Two-factor set-up for #encodeForHtml( prc.user.getUsername() )#</h2>

<p>
    Status:
    <strong>#prc.status.enabled ? "ON" : ( prc.status.methods.totp.pending ? "set-up started, not confirmed" : "off" )#</strong>.
    Recovery codes left: #prc.status.recoveryCodesRemaining#.
    <cfif prc.status.locked>Locked out after wrong codes.</cfif>
</p>

<cfif prc.flash.keyExists( "error" )>
    <p><strong>#encodeForHtml( prc.flash.error )#</strong></p>
</cfif>

<cfif prc.flash.keyExists( "recoveryCodes" )>
    <p><strong>Two-factor is on.</strong> These recovery codes are shown once:</p>
    <pre><cfloop array="#prc.flash.recoveryCodes#" index="code">#encodeForHtml( code )#
</cfloop></pre>
    <p>Now <a href="/login/logout/">log out</a> if needed and <a href="/login/">log in</a> as
    #encodeForHtml( prc.user.getUsername() )# with the password <code>twoFactorPassword</code>.
    Wait for the app to show a new code first: the code that confirmed set-up cannot be used again.</p>
</cfif>

<cfif prc.flash.keyExists( "secret" ) && len( prc.flash.secret )>
    <h3>1. Add the account to your authenticator app</h3>
    <p>Scan this code with the app:</p>
    <!--- Drawn in the browser by includes/js/qrcode.js, so the secret goes to no other server. --->
    <div id="qr" data-testid="qr"></div>
    <script src="/includes/js/qrcode.js"></script>
    <script>
        ( function() {
            var qr = qrcode( 0, "M" ); // 0 picks the smallest size that fits
            qr.addData( "#encodeForJavaScript( prc.flash.otpAuthUri )#" );
            qr.make();
            document.getElementById( "qr" ).innerHTML = qr.createSvgTag( { cellSize : 5, margin : 20 } );
        } )();
    </script>
    <p>Cannot scan? Choose "enter a setup key" in the app (time based, 6 digits) and type this key:</p>
    <pre>#encodeForHtml( prc.flash.secret )#</pre>

    <h3>2. Enter the code the app shows</h3>
    <form method="post" action="/enrol/confirm">
        <input type="hidden" name="secret" value="#encodeForHtmlAttribute( prc.flash.secret )#">
        <input type="hidden" name="otpAuthUri" value="#encodeForHtmlAttribute( prc.flash.otpAuthUri )#">
        <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" autofocus>
        <button type="submit">Confirm</button>
    </form>
</cfif>

<cfif !prc.status.enabled>
    <form method="post" action="/enrol/begin">
        <button type="submit">#prc.status.methods.totp.pending ? "Start again with a new key" : "Set up an authenticator app"#</button>
    </form>
</cfif>

<form method="post" action="/enrol/reset">
    <button type="submit">Remove all two-factor data for this user</button>
</form>
</cfoutput>
