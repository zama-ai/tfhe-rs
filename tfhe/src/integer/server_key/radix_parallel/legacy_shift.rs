use super::scalar_rotate::reduce_scalar_rotate_amount;
use super::shift::BarrelShifterOperation;
use crate::core_crypto::prelude::{CastFrom, UnsignedInteger, UnsignedNumeric};
use crate::integer::{IntegerRadixCiphertext, RadixCiphertext, ServerKey};

use std::ops::Rem;

pub(crate) struct LegacyShift<'a>(&'a ServerKey);

impl ServerKey {
    pub(crate) fn legacy_shift(&self) -> LegacyShift<'_> {
        assert!(
            self.message_modulus().0 == 4 && self.carry_modulus().0 == 4,
            "legacy-overshift requires 2 message bits and 2 carry bits"
        );
        LegacyShift(self)
    }
}

impl LegacyShift<'_> {
    fn shift_assign<T: IntegerRadixCiphertext>(
        &self,
        ct: &mut T,
        amount: &RadixCiphertext,
        direction: BarrelShifterOperation,
    ) {
        let amount = self.0.clean_for_default_binary_assign_op(ct, amount);
        let width = ct.blocks().len() * 2;
        if width != 0 {
            *ct = self.0.barrel_shift_bits_pow2_block_modulus::<_, true>(
                ct,
                &amount,
                direction,
                width.ceil_ilog2() as usize,
            );
        }
    }

    fn scalar_amount<
        T: IntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    >(
        ct: &T,
        amount: S,
    ) -> u64
    where
        u64: CastFrom<S>,
    {
        let width = ct.blocks().len() as u64 * 2;
        if width == 0 {
            return 0;
        }
        reduce_scalar_rotate_amount(amount, width)
    }

    pub(crate) fn left_shift_parallelized<T: IntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &RadixCiphertext,
    ) -> T {
        let mut result = ct.clone();
        self.left_shift_assign_parallelized(&mut result, amount);
        result
    }

    pub(crate) fn left_shift_assign_parallelized<T: IntegerRadixCiphertext>(
        &self,
        ct: &mut T,
        amount: &RadixCiphertext,
    ) {
        self.shift_assign(ct, amount, BarrelShifterOperation::LeftShift);
    }

    pub(crate) fn scalar_left_shift_parallelized<
        T: IntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    >(
        &self,
        ct: &T,
        amount: S,
    ) -> T
    where
        u64: CastFrom<S>,
    {
        let mut result = ct.clone();
        self.scalar_left_shift_assign_parallelized(&mut result, amount);
        result
    }

    pub(crate) fn scalar_left_shift_assign_parallelized<
        T: IntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    >(
        &self,
        ct: &mut T,
        amount: S,
    ) where
        u64: CastFrom<S>,
    {
        let amount = Self::scalar_amount(ct, amount);
        self.0
            .scalar_left_shift_assign_parallelized::<_, u64>(ct, amount)
    }

    pub(crate) fn right_shift_parallelized<T: IntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &RadixCiphertext,
    ) -> T {
        let mut result = ct.clone();
        self.right_shift_assign_parallelized(&mut result, amount);
        result
    }

    pub(crate) fn right_shift_assign_parallelized<T: IntegerRadixCiphertext>(
        &self,
        ct: &mut T,
        amount: &RadixCiphertext,
    ) {
        self.shift_assign(ct, amount, BarrelShifterOperation::RightShift);
    }

    pub(crate) fn scalar_right_shift_parallelized<
        T: IntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    >(
        &self,
        ct: &T,
        amount: S,
    ) -> T
    where
        u64: CastFrom<S>,
    {
        let mut result = ct.clone();
        self.scalar_right_shift_assign_parallelized(&mut result, amount);
        result
    }

    pub(crate) fn scalar_right_shift_assign_parallelized<
        T: IntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    >(
        &self,
        ct: &mut T,
        amount: S,
    ) where
        u64: CastFrom<S>,
    {
        let amount = Self::scalar_amount(ct, amount);
        self.0
            .scalar_right_shift_assign_parallelized::<_, u64>(ct, amount)
    }
}
