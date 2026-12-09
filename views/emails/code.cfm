<cfoutput>
<p>Your #len( args.issuer ) ? encodeForHTML( args.issuer ) & " " : ""#sign-in code is:</p>
<p style="font-size: 28px; font-weight: bold; letter-spacing: 4px; font-family: monospace;">#encodeForHTML( args.code )#</p>
<p>It works once and expires in #encodeForHTML( args.minutes )# minutes.</p>
<p>If you did not ask for this code, someone may know your password. Change it now.</p>
</cfoutput>
