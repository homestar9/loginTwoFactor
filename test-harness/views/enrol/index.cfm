<cfoutput>
<h2>Two-factor set-up for #encodeForHtml( prc.user.getUsername() )#</h2>

<p>
    Status: <strong>#prc.status.enabled ? "ON" : "off"#</strong>.
    <cfloop list="totp,sms,email" index="methodId">
        #methodId#: #prc.status.methods[ methodId ].confirmed ? "on" : ( prc.status.methods[ methodId ].pending ? "started" : "off" )#
        #encodeForHtml( prc.status.methods[ methodId ].destination )#<cfif prc.status.methods[ methodId ].replacing> (changing to #encodeForHtml( prc.status.methods[ methodId ].pendingDestination )#)</cfif>.
    </cfloop>
    Recovery codes left: #prc.status.recoveryCodesRemaining#.
    <cfif prc.status.locked>Locked out after wrong codes.</cfif>
</p>

<cfif prc.flash.keyExists( "error" )>
    <p><strong>#encodeForHtml( prc.flash.error )#</strong></p>
</cfif>

<cfif prc.flash.keyExists( "replaced" )>
    <p><strong>The #encodeForHtml( prc.flash.replaced )# method was changed.</strong> Recovery codes are unchanged.</p>
</cfif>

<cfif prc.flash.keyExists( "recoveryCodes" )>
    <cfif prc.flash.recoveryCodes.len()>
        <p><strong>Two-factor is on.</strong> These recovery codes are shown once:</p>
        <pre><cfloop array="#prc.flash.recoveryCodes#" index="code">#encodeForHtml( code )#
</cfloop></pre>
    <cfelse>
        <p><strong>The method is on.</strong></p>
    </cfif>
    <p>Now <a href="/login/logout/">log out</a> if needed and <a href="/login/">log in</a> as
    #encodeForHtml( prc.user.getUsername() )# with the password <code>twoFactorPassword</code>.
    For an authenticator, wait for the app to show a new code first: the code that confirmed
    set-up cannot be used again.</p>
</cfif>

<cfif prc.started.keyExists( "secret" )>
    <h3>1. Add the account to your authenticator app</h3>
    <p>Scan this code with the app:</p>
    <!--- Drawn in the browser by includes/js/qrcode.js, so the secret goes to no other server. --->
    <div id="qr" data-testid="qr"></div>
    <script src="/includes/js/qrcode.js"></script>
    <script>
        ( function() {
            var qr = qrcode( 0, "M" ); // 0 picks the smallest size that fits
            qr.addData( "#encodeForJavaScript( prc.started.otpAuthUri )#" );
            qr.make();
            document.getElementById( "qr" ).innerHTML = qr.createSvgTag( { cellSize : 5, margin : 20 } );
        } )();
    </script>
    <p>Cannot scan? Choose "enter a setup key" in the app (time based, 6 digits) and type this key:</p>
    <pre>#encodeForHtml( prc.started.secret )#</pre>

    <h3>2. Enter the code the app shows</h3>
<cfelseif prc.started.keyExists( "destination" )>
    <h3>Enter the code sent to #encodeForHtml( prc.started.destination )#</h3>
    <cfif !prc.started.sent><p><strong>The code could not be sent.</strong></p></cfif>
</cfif>

<cfif !prc.started.isEmpty()>
    <form method="post" action="/enrol/confirm">
        <input type="text" name="code" inputmode="numeric" autocomplete="one-time-code" autofocus>
        <button type="submit">Confirm</button>
    </form>
</cfif>

<cfif !prc.status.methods.totp.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="totp">
        <button type="submit">Set up an authenticator app</button>
    </form>
</cfif>
<cfif !prc.status.methods.sms.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="sms">
        <input type="tel" name="destination" placeholder="+14155550142">
        <button type="submit">Set up text messages</button>
    </form>
</cfif>
<cfif !prc.status.methods.email.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="email">
        <input type="email" name="destination" placeholder="twofactor@domain.com">
        <button type="submit">Set up email codes</button>
    </form>
</cfif>

<cfif prc.status.methods.totp.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="totp">
        <input type="hidden" name="replace" value="true">
        <button type="submit">Move to a new authenticator app</button>
    </form>
</cfif>
<cfif prc.status.methods.sms.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="sms">
        <input type="hidden" name="replace" value="true">
        <input type="tel" name="destination" placeholder="+447700900123">
        <button type="submit">Change the text message number</button>
    </form>
</cfif>
<cfif prc.status.methods.email.confirmed>
    <form method="post" action="/enrol/begin">
        <input type="hidden" name="methodId" value="email">
        <input type="hidden" name="replace" value="true">
        <input type="email" name="destination" placeholder="new@domain.com">
        <button type="submit">Change the email address</button>
    </form>
</cfif>

<form method="post" action="/enrol/reset">
    <button type="submit">Remove all two-factor data for this user</button>
</form>

<h3>Harness outbox</h3>
<p>Nothing is really sent. Emailed and texted codes appear here, newest first.</p>
<ul>
    <cfloop array="#prc.outbox#" index="item">
        <li>#encodeForHtml( item.via )#: <code>#encodeForHtml( item.code )#</code></li>
    </cfloop>
</ul>
</cfoutput>
