use crate::integer::keycache::KEY_CACHE;
use crate::shortint::parameters::{
    AtomicPatternParameters, PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::strings::ciphertext::{FheString, UIntArg};
use crate::strings::client_key::ClientKey;
use crate::strings::server_key::ServerKey;

const TEST_CASES_CONCAT: [&str; 5] = ["", "a", "ab", "abc", "abcd"];

#[test]
fn concat_test_parameterized() {
    concat_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn concat_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);
    // trivial
    for str_pad in 0..2 {
        for rhs_pad in 0..2 {
            for str in TEST_CASES_CONCAT {
                for rhs in TEST_CASES_CONCAT {
                    let expected_result = str.to_owned() + rhs;

                    let enc_lhs = FheString::new_trivial(&cks, str, Some(str_pad));
                    let enc_rhs = FheString::new_trivial(&cks, rhs, Some(rhs_pad));

                    let result = sk.concat(&enc_lhs, &enc_rhs);

                    assert_eq!(expected_result, cks.decrypt_ascii(&result));
                }
            }
        }
    }
    // encrypted
    {
        let str = "a";
        let str_pad = 1;
        let rhs = "b";
        let rhs_pad = 1;

        let expected_result = str.to_owned() + rhs;

        let enc_lhs = FheString::new(&cks, str, Some(str_pad));
        let enc_rhs = FheString::new(&cks, rhs, Some(rhs_pad));

        let result = sk.concat(&enc_lhs, &enc_rhs);

        assert_eq!(expected_result, cks.decrypt_ascii(&result));
    }
}

#[test]
fn repeat_test_parameterized() {
    repeat_test(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
}

#[allow(clippy::needless_pass_by_value)]
fn repeat_test<P>(param: P)
where
    P: Into<AtomicPatternParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sk = ServerKey::new(&sks);

    let cks = ClientKey::new(cks);
    // trivial
    for str_pad in 0..2 {
        for n in 0..3 {
            for str in TEST_CASES_CONCAT {
                for max in n..n + 2 {
                    let expected_result = str.repeat(n as usize);

                    let enc_str = FheString::new_trivial(&cks, str, Some(str_pad));

                    let enc_n = UIntArg::Enc(cks.trivial_encrypt_u16(n, Some(max)));

                    let clear_n = UIntArg::Clear(n);

                    for n in [clear_n, enc_n] {
                        let result = sk.repeat(&enc_str, &n);

                        assert_eq!(expected_result, cks.decrypt_ascii(&result));
                    }
                }
            }
        }
    }
    // encrypted
    {
        let str = "a";
        let str_pad = 1;
        let n = 1;
        let max = 2;

        let expected_result = str.repeat(n as usize);

        let enc_str = FheString::new(&cks, str, Some(str_pad));

        let enc_n = UIntArg::Enc(cks.encrypt_u16(n, Some(max)));

        let clear_n = UIntArg::Clear(n);

        for n in [clear_n, enc_n] {
            let result = sk.repeat(&enc_str, &n);

            assert_eq!(expected_result, cks.decrypt_ascii(&result));
        }
    }
}
