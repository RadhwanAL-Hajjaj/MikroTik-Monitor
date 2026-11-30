# ==========================================================================
# MikroTik Monitor - router setup (RouterOS v7)
#
# What it does:
#   1. Creates group "monitor-read" (read, test, rest-api) and the read-only
#      user the app signs in with. "test" is what lets the app run ping, so
#      the WAN tab's "Latency to 1.1.1.1" card works.
#   2. Optionally creates group "monitor-write" (read, write, test, rest-api)
#      and a separate user for speed limits, disconnecting devices and app
#      blocking. Leave writePass empty to skip it.
#   3. Turns on the REST API for your LAN only: HTTPS (www-ssl, port 443) with
#      a self-signed certificate, or plain HTTP (www, port 80).
#   4. Pings the target once from the router to prove the latency card will work.
#
# Safe to run more than once: anything that already exists is updated.
# It refuses to touch a user in the "full" group (such as admin).
#
# How to run:
#   a) Edit the settings below.
#   b) Either paste the whole file into WinBox > New Terminal,
#      or upload it in Files and run:  /import file-name=router-setup.rsc
#   c) Delete the file from the router afterwards: it contains passwords.
# ==========================================================================
{
# ---------------- Settings: edit these before running ----------------------
:local monUser "dashboard"
:local monPass "CHANGE-ME"
:local writeUser "monitor-admin"
:local writePass ""
# Interface that holds your LAN address ("bridge" on the default config).
:local lanIface "bridge"
# Leave empty to use that interface's subnet, or set e.g. "192.168.88.0/24".
:local lanSubnet ""
# true = HTTPS on port 443 (recommended), false = plain HTTP on port 80.
:local useHttps true
:local pingTarget "1.1.1.1"
# ---------------------------------------------------------------------------

:put "MikroTik Monitor: router setup"

# --- Checks before changing anything ---------------------------------------
:local ver [/system resource get version]
:if ([:pick $ver 0 1] != "7") do={
  :error ("This script needs RouterOS v7; this router runs " . $ver . ".")
}
:if (($monPass = "CHANGE-ME") || ([:len $monPass] < 8)) do={
  :error "Set monPass at the top of the script to a password of at least 8 characters."
}
:if (($writePass != "") && ([:len $writePass] < 8)) do={
  :error "writePass must be at least 8 characters (or empty to skip the write user)."
}
:if (($writePass != "") && ($writeUser = $monUser)) do={
  :error "Use different names for monUser and writeUser."
}
:local checkUsers {$monUser}
:if ($writePass != "") do={ :set checkUsers {$monUser; $writeUser} }
:foreach u in=$checkUsers do={
  :local ids [/user find where name=$u]
  :if ([:len $ids] > 0) do={
    :if ([/user get [:pick $ids 0] group] = "full") do={
      :error ("User " . $u . " has full access. Pick another name; this script will not change that user.")
    }
  }
}

# --- LAN address and subnet --------------------------------------------------
:local lanIds [/ip address find where interface=$lanIface disabled=no]
:if ([:len $lanIds] = 0) do={
  :error ("No IP address on interface " . $lanIface . ". Set lanIface (and lanSubnet) at the top.")
}
:local lanAddr [/ip address get [:pick $lanIds 0] address]
:local slash [:find $lanAddr "/"]
:local routerIp [:pick $lanAddr 0 $slash]
:if ($lanSubnet = "") do={
  :set lanSubnet ([/ip address get [:pick $lanIds 0] network] . [:pick $lanAddr $slash [:len $lanAddr]])
}
:put ("LAN: router " . $routerIp . ", API allowed from " . $lanSubnet)

# --- 1. Read-only group and user -------------------------------------------
# Older v7 releases have no "rest-api" policy; "api" is used there instead.
:local readPol "read,test,rest-api"
:if ([:len [/user group find where name="monitor-read"]] = 0) do={
  :do {
    /user group add name="monitor-read" policy=$readPol comment="MikroTik Monitor: read-only"
  } on-error={
    :set readPol "read,test,api"
    /user group add name="monitor-read" policy=$readPol comment="MikroTik Monitor: read-only"
  }
} else={
  :do {
    /user group set [find where name="monitor-read"] policy=$readPol
  } on-error={
    :set readPol "read,test,api"
    /user group set [find where name="monitor-read"] policy=$readPol
  }
}
:if ([:len [/user find where name=$monUser]] = 0) do={
  /user add name=$monUser group="monitor-read" password=$monPass comment="MikroTik Monitor: read-only"
} else={
  /user set [find where name=$monUser] group="monitor-read" password=$monPass
}
:put ("Read-only user " . $monUser . " is in group monitor-read (" . $readPol . ")")

# --- 2. Optional user for device controls ----------------------------------
:if ($writePass != "") do={
  :local writePol "read,write,test,rest-api"
  :if ([:len [/user group find where name="monitor-write"]] = 0) do={
    :do {
      /user group add name="monitor-write" policy=$writePol comment="MikroTik Monitor: speed limits, disconnect, app blocking"
    } on-error={
      :set writePol "read,write,test,api"
      /user group add name="monitor-write" policy=$writePol comment="MikroTik Monitor: speed limits, disconnect, app blocking"
    }
  } else={
    :do {
      /user group set [find where name="monitor-write"] policy=$writePol
    } on-error={
      :set writePol "read,write,test,api"
      /user group set [find where name="monitor-write"] policy=$writePol
    }
  }
  :if ([:len [/user find where name=$writeUser]] = 0) do={
    /user add name=$writeUser group="monitor-write" password=$writePass comment="MikroTik Monitor: device controls"
  } else={
    /user set [find where name=$writeUser] group="monitor-write" password=$writePass
  }
  :put ("Write user " . $writeUser . " is in group monitor-write (" . $writePol . ")")
}

# --- 3. REST API service, LAN only ------------------------------------------
:local proto "HTTPS"
:local port 443
:if ($useHttps) do={
  :if ([:len [/certificate find where name="monitor-https"]] = 0) do={
    :put "Creating a self-signed certificate (this can take up to a minute)..."
    /certificate add name="monitor-https" common-name=$routerIp days-valid=3650 key-size=2048 \
      key-usage=key-cert-sign,crl-sign,digital-signature,key-encipherment,tls-server
    # key-cert-sign lets it sign itself; without it RouterOS 7.25 says "CA not found".
    /certificate sign "monitor-https"
  }
  :local tries 0
  :while (([:len [/certificate find where name="monitor-https" private-key=yes]] = 0) && ($tries < 90)) do={
    :delay 1s
    :set tries ($tries + 1)
  }
  :if ([:len [/certificate find where name="monitor-https" private-key=yes]] = 0) do={
    :error "The certificate was not ready in time. Run the script again in a minute."
  }
  /ip service set www-ssl certificate="monitor-https" disabled=no address=$lanSubnet
  :set port [/ip service get www-ssl port]
} else={
  /ip service set www disabled=no address=$lanSubnet
  :set proto "HTTP"
  :set port [/ip service get www port]
}
:put ("REST API on " . $proto . " port " . $port . ", reachable from " . $lanSubnet . " only")

# --- 4. Ping test for the latency card ---------------------------------------
:local got [/ping $pingTarget count=4]
:if ($got > 0) do={
  :put ("Ping to " . $pingTarget . ": " . $got . " of 4 replies. The latency card will work.")
} else={
  :put ("WARNING: no replies from " . $pingTarget . ". Check the router's internet connection,")
  :put "or choose another ping target in the app (Alerts > Alert rules > Ping target)."
}

# --- Summary -----------------------------------------------------------------
:put ""
:put "Done. Sign in to MikroTik Monitor with:"
:put ("  Protocol " . $proto . ", address " . $routerIp . ", port " . $port)
:put ("  Username " . $monUser)
:if ($writePass != "") do={
  :put ("  For speed limits, disconnecting and app blocking, unlock controls as " . $writeUser)
}
:put "If you tightened the input firewall chain, allow TCP port above from your LAN."
:put "Now delete this script file from the router: it contains passwords."
}
