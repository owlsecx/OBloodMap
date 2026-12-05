// OBloodMap — offline Active Directory attack-path mapper.
//
// Reads collected AD data (BloodHound-style exports you already have) and finds
// the shortest paths to Domain Admins, then ranks the choke-point edges to cut
// first. Offline and read-only — it never queries a domain or the network.
//
// Author  : khaled.s.haddad
// Website : owlsec.org
// License : GPL-3.0
// Go      : 1.21+ (standard library only)
package main
