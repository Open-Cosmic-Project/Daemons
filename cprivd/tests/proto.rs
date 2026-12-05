use cprivd::broker::{AuthFailure, ChallengeInfo, DenyReason, Outcome, RetryInfo};
use cprivd::proto::*;
use cprivd::ExeError;
use cosmic_authtoken::Method;
use std::io::Cursor;
use std::path::PathBuf;

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    write_frame(&mut v, payload).unwrap();
    v
}

#[test]
fn frames_roundtrip() {
    for payload in [&b"x"[..], &b"{\"op\":\"cancel\"}"[..], &vec![7u8; MAX_FRAME][..]] {
        let bytes = frame(payload);
        assert_eq!(bytes.len(), 4 + payload.len());
        assert_eq!(read_frame(&mut Cursor::new(bytes)).unwrap(), payload);
    }
    // varios marcos seguidos
    let mut s = frame(b"uno");
    s.extend(frame(b"dos"));
    let mut c = Cursor::new(s);
    assert_eq!(read_frame(&mut c).unwrap(), b"uno");
    assert_eq!(read_frame(&mut c).unwrap(), b"dos");
    assert!(matches!(read_frame(&mut c), Err(ProtoError::Eof)));
}

#[test]
fn write_refuses_empty_and_oversized() {
    let mut v = Vec::new();
    assert!(write_frame(&mut v, b"").is_err());
    assert!(write_frame(&mut v, &vec![0u8; MAX_FRAME + 1]).is_err());
    assert!(v.is_empty(), "no debe escribir nada a medias");
}

#[test]
fn read_rejects_bad_frames_without_allocating() {
    // vacío = fin limpio
    assert!(matches!(read_frame(&mut Cursor::new(Vec::new())), Err(ProtoError::Eof)));
    // cabecera incompleta
    assert!(matches!(read_frame(&mut Cursor::new(vec![0, 0])), Err(ProtoError::Io(_))));
    // longitud cero
    assert!(matches!(read_frame(&mut Cursor::new(vec![0, 0, 0, 0])), Err(ProtoError::Empty)));
    // longitud gigante: se rechaza solo con mirar la cabecera (no hay payload que leer)
    for n in [MAX_FRAME as u32 + 1, u32::MAX] {
        let r = read_frame(&mut Cursor::new(n.to_be_bytes().to_vec()));
        assert!(matches!(r, Err(ProtoError::TooLarge(_))), "{n}");
    }
    // carga truncada
    let mut b = 10u32.to_be_bytes().to_vec();
    b.extend(b"corto");
    assert!(matches!(read_frame(&mut Cursor::new(b)), Err(ProtoError::Io(_))));
}

#[test]
fn parses_valid_client_messages() {
    let m = ClientMsg::parse(br#"{"op":"run","v":1,"argv":["sps","-Syu"],"term":"xterm-256color"}"#).unwrap();
    assert_eq!(
        m,
        ClientMsg::Run { v: 1, argv: vec!["sps".into(), "-Syu".into()], term: Some("xterm-256color".into()) }
    );
    assert!(matches!(
        ClientMsg::parse(br#"{"op":"run","v":1,"argv":["ls"]}"#).unwrap(),
        ClientMsg::Run { term: None, .. }
    ));
    assert!(matches!(
        ClientMsg::parse(br#"{"op":"pin","challenge":5,"pin":"482913"}"#).unwrap(),
        ClientMsg::Pin { challenge: 5, .. }
    ));
    assert_eq!(ClientMsg::parse(br#"{"op":"biometric","challenge":9}"#).unwrap(), ClientMsg::Biometric { challenge: 9 });
    assert_eq!(ClientMsg::parse(br#"{"op":"cancel","challenge":9}"#).unwrap(), ClientMsg::Cancel { challenge: 9 });
}

#[test]
fn rejects_invalid_client_messages() {
    let bad: &[&[u8]] = &[
        b"",
        b"no es json",
        b"[]",
        b"null",
        br#"{"op":"sudo"}"#,                                       // operación desconocida
        br#"{"v":1,"argv":["ls"]}"#,                               // sin op
        br#"{"op":"run","v":1}"#,                                  // sin argv
        br#"{"op":"run","v":1,"argv":"ls"}"#,                      // tipo equivocado
        br#"{"op":"run","v":1,"argv":["ls"],"uid":0}"#,            // campo desconocido: el cliente no elige uid
        br#"{"op":"run","v":1,"argv":["ls"],"profile":"admin"}"#,  // ni perfil
        br#"{"op":"pin","challenge":-1,"pin":"x"}"#,
        br#"{"op":"pin","challenge":1,"pin":5}"#,
        br#"{"op":"cancel","challenge":1,"extra":true}"#,
    ];
    for b in bad {
        assert!(
            matches!(ClientMsg::parse(b), Err(ProtoError::Json(_))),
            "{}",
            String::from_utf8_lossy(b)
        );
    }
    assert!(matches!(
        ClientMsg::parse(br#"{"op":"run","v":2,"argv":["ls"]}"#),
        Err(ProtoError::Version(2))
    ));
    assert!(matches!(
        ClientMsg::parse(br#"{"op":"run","v":0,"argv":["ls"]}"#),
        Err(ProtoError::Version(0))
    ));
}

#[test]
fn the_pin_never_shows_up_in_debug_output() {
    let m = ClientMsg::parse(br#"{"op":"pin","challenge":5,"pin":"482913"}"#).unwrap();
    let dbg = format!("{m:?}");
    assert!(!dbg.contains("482913"), "{dbg}");
    assert!(dbg.contains("***"));
    match m {
        ClientMsg::Pin { pin, .. } => assert_eq!(pin.expose(), "482913"),
        _ => unreachable!(),
    }
    let c = cprivd::Cred::Pin("482913".into());
    assert!(!format!("{c:?}").contains("482913"));
}

#[test]
fn server_messages_have_the_documented_shape() {
    let j = |o: &Outcome| -> serde_json::Value {
        serde_json::from_slice(&ServerMsg::from_outcome(o).to_bytes()).unwrap()
    };
    let ch = Outcome::Challenge(ChallengeInfo {
        id: 77,
        method: Method::Biometric,
        pin_locked_for: 0,
        exe: PathBuf::from("/usr/bin/sps"),
        args: vec!["-Syu".into()],
        profile: "sps".into(),
        require_pin: false,
    });
    let v = j(&ch);
    assert_eq!(v["op"], "challenge");
    assert_eq!(v["challenge"], 77);
    assert_eq!(v["method"], "biometric");
    assert_eq!(v["exe"], "/usr/bin/sps");
    assert_eq!(v["args"][0], "-Syu");
    assert_eq!(v["profile"], "sps");
    assert_eq!(v["require_pin"], false);

    let retry = Outcome::Retry(RetryInfo {
        failure: AuthFailure::WrongPin { free_attempts: 3 },
        method: Method::Pin,
        pin_locked_for: 0,
    });
    let v = j(&retry);
    assert_eq!(v["op"], "retry");
    assert_eq!(v["free_attempts"], 3);
    assert!(v["retry_after"].is_null());
    let locked = Outcome::Retry(RetryInfo {
        failure: AuthFailure::Locked { retry_after: 30 },
        method: Method::Pin,
        pin_locked_for: 30,
    });
    assert_eq!(j(&locked)["retry_after"], 30);

    let denied = Outcome::Denied(DenyReason::NotAllowed);
    assert_eq!(j(&denied), serde_json::json!({"op":"denied","reason":"no permitido"}));
}

#[test]
fn denials_do_not_leak_internal_details() {
    let leak = DenyReason::Exe(ExeError::Untrusted("/usr/bin/secreto: propietario uid 1000".into()));
    let msg = ServerMsg::from_outcome(&Outcome::Denied(leak.clone()));
    let text = String::from_utf8(msg.to_bytes()).unwrap();
    assert!(!text.contains("secreto") && !text.contains("uid"), "{text}");
    // el detalle sí está disponible para el registro de auditoría
    assert!(leak.to_string().contains("secreto"));
    let tok = DenyReason::TokenRejected("firma inválida".into());
    assert!(!ServerMsg::from_outcome(&Outcome::Denied(tok)).to_bytes().windows(5).any(|w| w == b"firma"));
}
