use windows::{
    Win32::{
        Foundation::{E_FAIL, HWND},
        Networking::WindowsWebServices::{
            WEBAUTHN_ASSERTION, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION,
            WEBAUTHN_CLIENT_DATA, WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WebAuthNAuthenticatorGetAssertion, WebAuthNFreeAssertion,
        },
    },
    core::{GUID, HSTRING, PCWSTR, Result},
};

use crate::passkey_creation::{copied, length};

pub struct SignInRequest {
    pub relying_party: String,
    pub client_data: Vec<u8>,
    pub hash_algorithm: String,
    pub user_verification: u32,
    pub timeout: u32,
}

#[derive(Debug, PartialEq)]
pub struct SignedInPasskey {
    pub credential: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user_id: Vec<u8>,
}

struct Answer(*mut WEBAUTHN_ASSERTION);

impl Drop for Answer {
    fn drop(&mut self) {
        unsafe { WebAuthNFreeAssertion(self.0) };
    }
}

unsafe fn read(answer: &WEBAUTHN_ASSERTION) -> Option<SignedInPasskey> {
    unsafe {
        Some(SignedInPasskey {
            credential: copied(answer.Credential.pbId, answer.Credential.cbId)?,
            authenticator_data: copied(answer.pbAuthenticatorData, answer.cbAuthenticatorData)?,
            signature: copied(answer.pbSignature, answer.cbSignature)?,
            user_id: copied(answer.pbUserId, answer.cbUserId)?,
        })
    }
}

pub fn sign_in(window: u64, request: &SignInRequest, cancellation: &GUID) -> Result<SignedInPasskey> {
    let relying_party = HSTRING::from(&request.relying_party);
    let hash_algorithm = HSTRING::from(&request.hash_algorithm);
    let mut cancellation = *cancellation;
    let client_data = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: length(&request.client_data)?,
        pbClientDataJSON: request.client_data.as_ptr().cast_mut(),
        pwszHashAlgId: PCWSTR(hash_algorithm.as_ptr()),
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS_CURRENT_VERSION,
        dwTimeoutMilliseconds: request.timeout,
        dwUserVerificationRequirement: request.user_verification,
        pCancellationId: &mut cancellation,
        ..Default::default()
    };
    unsafe {
        let answer = Answer(WebAuthNAuthenticatorGetAssertion(HWND(window as _), &relying_party, &client_data, Some(&options))?);
        answer.0.as_ref().and_then(|answer| read(answer)).ok_or_else(|| E_FAIL.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;
    use windows::Win32::Networking::WindowsWebServices::WEBAUTHN_CREDENTIAL;

    #[test]
    fn an_answer_is_copied() {
        let (mut credential, mut authenticator, mut signature, mut user) = ([1_u8, 2], [3], [4, 5], [6]);
        let answer = WEBAUTHN_ASSERTION {
            Credential: WEBAUTHN_CREDENTIAL { cbId: 2, pbId: credential.as_mut_ptr(), ..Default::default() },
            cbAuthenticatorData: 1,
            pbAuthenticatorData: authenticator.as_mut_ptr(),
            cbSignature: 2,
            pbSignature: signature.as_mut_ptr(),
            cbUserId: 1,
            pbUserId: user.as_mut_ptr(),
            ..Default::default()
        };
        assert_eq!(
            unsafe { read(&answer) },
            Some(SignedInPasskey { credential: vec![1, 2], authenticator_data: vec![3], signature: vec![4, 5], user_id: vec![6] })
        );
        assert_eq!(unsafe { read(&WEBAUTHN_ASSERTION { cbUserId: 0, ..answer }) }, None);
        assert_eq!(
            unsafe {
                read(&WEBAUTHN_ASSERTION {
                    Credential: WEBAUTHN_CREDENTIAL { cbId: 2, pbId: null_mut(), ..Default::default() },
                    ..answer
                })
            },
            None
        );
        assert_eq!(unsafe { read(&WEBAUTHN_ASSERTION::default()) }, None);
    }
}