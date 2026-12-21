lappend auto_path [file dirname [info script]]
package require ossltest

namespace eval is_openssl_bug {
	proc asn1_item_verify_with_provider {} {
		global OPENSSL_APP

		set is_affected_version 0

		set openssl_ver [exec $OPENSSL_APP version]
		# Fixed in OpenSSL 4.1, and by the patches for 3.5, 3.6.0 and 4.0.0
		if {[regexp {^OpenSSL (3\.|4\.0\.0)} $openssl_ver]} {
			if {![info exists ::env(TLS13_PATCHED_OPENSSL)] || $::env(TLS13_PATCHED_OPENSSL) != 1} {
				set is_affected_version 1
			}
		}

		return $is_affected_version
	}

	namespace export asn1_item_verify_with_provider
}

package provide is_openssl_bug 0.1