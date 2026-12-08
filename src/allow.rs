use std::net::{IpAddr, Ipv4Addr};

#[derive(Debug, Clone, PartialEq)]
pub struct AllowList {
    ranges: Vec<(u32, u8)>,
    ports: Option<Vec<(u16, u16)>>,
}

impl AllowList {
    pub fn parse(ranges: &[String], ports: Option<&[String]>) -> Result<AllowList, String> {
        if ranges.is_empty() {
            return Err("allow: empty; list at least one range".to_string());
        }

        let mut parsed_ranges = Vec::with_capacity(ranges.len());
        for item in ranges {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                return Err(format!("allow: {item} is not an IPv4 range (a.b.c.d/n)"));
            }

            let (addr_str, prefix_len) = match trimmed.split_once('/') {
                Some((a, p)) => {
                    let Ok(len) = p.parse::<u8>() else {
                        return Err(format!("allow: {item} is not an IPv4 range (a.b.c.d/n)"));
                    };
                    if len > 32 {
                        return Err(format!("allow: {item} is not an IPv4 range (a.b.c.d/n)"));
                    }
                    (a, len)
                }
                None => (trimmed, 32),
            };

            let Ok(ipv4) = addr_str.parse::<Ipv4Addr>() else {
                return Err(format!("allow: {item} is not an IPv4 range (a.b.c.d/n)"));
            };

            let raw: u32 = u32::from(ipv4);
            let mask = if prefix_len == 0 {
                0
            } else {
                !0u32 << (32 - prefix_len)
            };
            let net = raw & mask;
            parsed_ranges.push((net, prefix_len));
        }

        let parsed_ports = match ports {
            None => None,
            Some(p_list) => {
                if p_list.is_empty() {
                    return Err("allow_ports: empty; leave it out to allow every port".to_string());
                }
                let mut ports_vec = Vec::with_capacity(p_list.len());
                for item in p_list {
                    let trimmed = item.trim();
                    if trimmed.is_empty() {
                        return Err(format!(
                            "allow_ports: {item} is not a port or port range (1-65535)"
                        ));
                    }

                    let (start, end) = match trimmed.split_once('-') {
                        Some((s, e)) => {
                            let (s_trim, e_trim) = (s.trim(), e.trim());
                            let Ok(p1) = s_trim.parse::<u16>() else {
                                return Err(format!(
                                    "allow_ports: {item} is not a port or port range (1-65535)"
                                ));
                            };
                            let Ok(p2) = e_trim.parse::<u16>() else {
                                return Err(format!(
                                    "allow_ports: {item} is not a port or port range (1-65535)"
                                ));
                            };
                            if p1 == 0 || p2 == 0 || p1 > p2 {
                                return Err(format!(
                                    "allow_ports: {item} is not a port or port range (1-65535)"
                                ));
                            }
                            (p1, p2)
                        }
                        None => {
                            let Ok(p) = trimmed.parse::<u16>() else {
                                return Err(format!(
                                    "allow_ports: {item} is not a port or port range (1-65535)"
                                ));
                            };
                            if p == 0 {
                                return Err(format!(
                                    "allow_ports: {item} is not a port or port range (1-65535)"
                                ));
                            }
                            (p, p)
                        }
                    };
                    ports_vec.push((start, end));
                }
                Some(ports_vec)
            }
        };

        Ok(AllowList {
            ranges: parsed_ranges,
            ports: parsed_ports,
        })
    }

    pub fn permits(&self, addr: IpAddr, port: u16) -> bool {
        if port == 0 {
            return false;
        }

        let IpAddr::V4(ipv4) = addr else {
            return false;
        };

        if let Some(ref ports) = self.ports
            && !ports
                .iter()
                .any(|&(start, end)| (start..=end).contains(&port))
        {
            return false;
        }

        let raw: u32 = u32::from(ipv4);
        self.ranges.iter().any(|&(net, prefix_len)| {
            if prefix_len == 0 {
                true
            } else {
                let mask = !0u32 << (32 - prefix_len);
                (raw & mask) == net
            }
        })
    }

    pub fn contains_range(&self, net: u32, prefix: u8) -> bool {
        self.ranges.iter().any(|&(anet, aprefix)| {
            if aprefix <= prefix {
                let mask = if aprefix == 0 {
                    0
                } else {
                    !0u32 << (32 - aprefix)
                };
                (net & mask) == anet
            } else {
                false
            }
        })
    }

    pub fn permits_port(&self, port: u16) -> bool {
        if port == 0 {
            return false;
        }

        match &self.ports {
            None => true,
            Some(ports) => ports
                .iter()
                .any(|&(start, end)| (start..=end).contains(&port)),
        }
    }

    pub fn allows_every_address(&self) -> bool {
        self.ranges.iter().any(|&(_, prefix_len)| prefix_len == 0)
    }

    pub fn ranges_text(&self) -> Vec<String> {
        self.ranges
            .iter()
            .map(|&(net, prefix_len)| {
                let ip = Ipv4Addr::from(net);
                format!("{ip}/{prefix_len}")
            })
            .collect()
    }

    pub fn ports_text(&self) -> String {
        match &self.ports {
            None => "all".to_string(),
            Some(ports) => ports
                .iter()
                .map(|&(start, end)| {
                    if start == end {
                        format!("{start}")
                    } else {
                        format!("{start}-{end}")
                    }
                })
                .collect::<Vec<_>>()
                .join(","),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn test_permits_slash_32() {
        let al = AllowList::parse(&["192.168.1.1/32".to_string()], None).expect("valid parse");
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 80));
    }

    #[test]
    fn test_permits_slash_0() {
        let al = AllowList::parse(&["0.0.0.0/0".to_string()], None).expect("valid parse");
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0)), 80));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(255, 255, 255, 255)), 80));
    }

    #[test]
    fn test_prefix_edges_and_masking() {
        let al = AllowList::parse(&["10.20.0.0/16".to_string()], None).expect("valid parse");
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(10, 20, 0, 0)), 80));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(10, 20, 255, 255)), 80));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(10, 19, 255, 255)), 80));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(10, 21, 0, 0)), 80));

        // host bits get masked (10.1.2.3/16 permits 10.1.200.1)
        let masked = AllowList::parse(&["10.1.2.3/16".to_string()], None).expect("valid parse");
        assert!(masked.permits(IpAddr::V4(Ipv4Addr::new(10, 1, 200, 1)), 80));
        assert_eq!(masked.ranges_text(), vec!["10.1.0.0/16".to_string()]);
    }

    #[test]
    fn test_bare_address_equals_slash_32() {
        let bare = AllowList::parse(&["10.0.0.1".to_string()], None).expect("valid parse");
        let slash32 = AllowList::parse(&["10.0.0.1/32".to_string()], None).expect("valid parse");
        assert_eq!(bare, slash32);
        assert_eq!(bare.ranges_text(), vec!["10.0.0.1/32".to_string()]);
    }

    #[test]
    fn test_ipv6_refused() {
        let al = AllowList::parse(&["0.0.0.0/0".to_string()], None).expect("valid parse");
        assert!(!al.permits(IpAddr::V6(Ipv6Addr::LOCALHOST), 80));
        assert!(!al.permits(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 80));
    }

    #[test]
    fn test_port_checks() {
        let ports = vec!["8000 - 8100".to_string(), " 443 ".to_string()];
        let al = AllowList::parse(&["0.0.0.0/0".to_string()], Some(&ports)).expect("valid parse");
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8000));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8100));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8050));
        assert!(al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 7999));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 8101));
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 80));

        // ports None permits any port 1..=65535; port 0 refused
        let all_ports = AllowList::parse(&["0.0.0.0/0".to_string()], None).expect("valid parse");
        assert!(all_ports.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 1));
        assert!(all_ports.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 65535));
        assert!(!all_ports.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0));

        // port 0 also refused when port set specifies it or otherwise
        assert!(!al.permits(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0));
    }

    #[test]
    fn test_error_texts() {
        // empty ranges
        let err = AllowList::parse(&[], None).expect_err("should fail");
        assert_eq!(err, "allow: empty; list at least one range");

        // bad range items
        let bad_ranges = [
            "::1",
            "10.0.0.1/33",
            "10.0.0.1/foo",
            "10.0.0.256",
            "",
            "   ",
            "10.0.0.1/16/24",
        ];
        for item in bad_ranges {
            let err = AllowList::parse(&[item.to_string()], None).expect_err("should fail");
            assert_eq!(
                err,
                format!("allow: {item} is not an IPv4 range (a.b.c.d/n)")
            );
        }

        // empty ports slice
        let err = AllowList::parse(&["1.1.1.1".to_string()], Some(&[])).expect_err("should fail");
        assert_eq!(err, "allow_ports: empty; leave it out to allow every port");

        // bad port items
        let bad_ports = [
            "0",
            "65536",
            "foo",
            "",
            " ",
            "8100-8000",
            "0-100",
            "100-0",
            "100-65536",
            "100-200-300",
        ];
        for item in bad_ports {
            let err = AllowList::parse(&["1.1.1.1".to_string()], Some(&[item.to_string()]))
                .expect_err("should fail");
            assert_eq!(
                err,
                format!("allow_ports: {item} is not a port or port range (1-65535)")
            );
        }
    }

    #[test]
    fn test_ranges_text_ports_text_and_allows_every_address() {
        let al = AllowList::parse(
            &[
                " 10.1.2.3/16 ".to_string(),
                "192.168.1.1".to_string(),
                "0.0.0.0/0".to_string(),
            ],
            Some(&[
                " 8000 - 8100 ".to_string(),
                "443".to_string(),
                "80 - 80".to_string(),
            ]),
        )
        .expect("valid parse");

        assert!(al.allows_every_address());
        assert_eq!(
            al.ranges_text(),
            vec![
                "10.1.0.0/16".to_string(),
                "192.168.1.1/32".to_string(),
                "0.0.0.0/0".to_string()
            ]
        );
        assert_eq!(al.ports_text(), "8000-8100,443,80");

        let al_no_every = AllowList::parse(&["10.0.0.0/8".to_string()], None).expect("valid parse");
        assert!(!al_no_every.allows_every_address());
        assert_eq!(al_no_every.ports_text(), "all");
    }

    #[test]
    fn test_contains_range() {
        let al = AllowList::parse(&["10.20.0.0/16".to_string()], None).expect("valid parse");
        assert!(al.contains_range(u32::from(Ipv4Addr::new(10, 20, 0, 0)), 16));
        assert!(al.contains_range(u32::from(Ipv4Addr::new(10, 20, 5, 0)), 24));
        assert!(al.contains_range(u32::from(Ipv4Addr::new(10, 20, 5, 7)), 32));
        assert!(!al.contains_range(u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8));
        assert!(!al.contains_range(u32::from(Ipv4Addr::new(10, 21, 0, 0)), 24));
        assert!(!al.contains_range(u32::from(Ipv4Addr::new(0, 0, 0, 0)), 0));

        let al_slash_0 = AllowList::parse(&["0.0.0.0/0".to_string()], None).expect("valid parse");
        assert!(al_slash_0.contains_range(u32::from(Ipv4Addr::new(0, 0, 0, 0)), 0));
        assert!(al_slash_0.contains_range(u32::from(Ipv4Addr::new(192, 168, 1, 0)), 24));

        let al_union = AllowList::parse(
            &["10.20.0.0/24".to_string(), "10.20.1.0/24".to_string()],
            None,
        )
        .expect("valid parse");
        assert!(!al_union.contains_range(u32::from(Ipv4Addr::new(10, 20, 0, 0)), 23));

        let al_slash_32 =
            AllowList::parse(&["127.0.0.1/32".to_string()], None).expect("valid parse");
        assert!(!al_slash_32.contains_range(u32::from(Ipv4Addr::new(127, 0, 0, 0)), 30));
        assert!(al_slash_32.contains_range(u32::from(Ipv4Addr::new(127, 0, 0, 1)), 32));
    }

    #[test]
    fn test_permits_port() {
        let al_none = AllowList::parse(&["0.0.0.0/0".to_string()], None).expect("valid parse");
        assert!(al_none.permits_port(1));
        assert!(al_none.permits_port(65535));
        assert!(!al_none.permits_port(0));

        let ports = vec!["22".to_string(), "8000-8100".to_string()];
        let al_ports =
            AllowList::parse(&["0.0.0.0/0".to_string()], Some(&ports)).expect("valid parse");
        assert!(al_ports.permits_port(22));
        assert!(al_ports.permits_port(8000));
        assert!(al_ports.permits_port(8050));
        assert!(al_ports.permits_port(8100));
        assert!(!al_ports.permits_port(21));
        assert!(!al_ports.permits_port(23));
        assert!(!al_ports.permits_port(7999));
        assert!(!al_ports.permits_port(8101));
        assert!(!al_ports.permits_port(0));
    }
}
