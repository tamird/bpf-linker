use std::{marker::PhantomData, mem::discriminant, ptr, slice};

use gimli::DwTag;
use llvm_sys::{
    core::{
        LLVMGetNumOperands, LLVMGetOperand, LLVMMDNodeInContext2, LLVMReplaceMDNodeOperandWith,
        LLVMValueAsMetadata,
    },
    debuginfo::{
        LLVMDIFlags, LLVMDISubprogramGetLine, LLVMDITypeGetFlags, LLVMDITypeGetName,
        LLVMDITypeGetOffsetInBits, LLVMGetDINodeTag, LLVMGetMetadataKind, LLVMMetadataKind,
    },
    prelude::{LLVMMetadataRef, LLVMValueRef},
};

use crate::llvm::{LLVMContext, LLVMGetMDString, types::ir::Metadata};

fn mdstring<'a>(mdstring: LLVMValueRef) -> Option<&'a [u8]> {
    if mdstring.is_null() {
        return None;
    }
    let mut len = 0;
    let ptr = unsafe { LLVMGetMDString(mdstring, &mut len) };
    (!ptr.is_null()).then(|| unsafe { slice::from_raw_parts(ptr.cast(), len as usize) })
}

/// Returns a DWARF tag for the given debug info node.
///
/// This function should be called in `tag` method of all LLVM debug info types
/// inheriting from [`DINode`](https://llvm.org/doxygen/classllvm_1_1DINode.html).
///
/// # Safety
///
/// This function assumes that the given `metadata_ref` corresponds to a valid
/// instance of [LLVM `DINode`](https://llvm.org/doxygen/classllvm_1_1DINode.html).
/// It's the caller's responsibility to ensure this invariant, as this function
/// doesn't perform any validation checks.
unsafe fn di_node_tag(metadata_ref: LLVMMetadataRef) -> DwTag {
    DwTag(unsafe { LLVMGetDINodeTag(metadata_ref) })
}

/// Represents the operands for a [`DIType`]. The enum values correspond to the
/// operand indices within metadata nodes.
#[repr(u32)]
enum DITypeOperand {
    /// Name of the type.
    /// [Reference in LLVM code](https://github.com/llvm/llvm-project/blob/llvmorg-17.0.3/llvm/include/llvm/IR/DebugInfoMetadata.h#L743).
    Name = 2,
}

/// Returns the name of the type.
///
/// This function should be called in `name` method of `DIType` and all other
/// LLVM debug info types inheriting from it.
///
/// # Safety
///
/// This function assumes that the given `metadata_ref` corresponds to a valid
/// instance of [LLVM `DIType`](https://llvm.org/doxygen/classllvm_1_1DIType.html).
/// It's the caller's responsibility to ensure this invariant, as this function
/// doesn't perform any validation checks.
unsafe fn di_type_name<'a>(metadata_ref: LLVMMetadataRef) -> Option<&'a [u8]> {
    let mut len = 0;
    // `LLVMDITypeGetName` doesn't allocate any memory, it just returns
    // a pointer to the string which is already a part of `DIType`:
    // https://github.com/llvm/llvm-project/blob/eee1f7cef856241ad7d66b715c584d29b1c89ca9/llvm/lib/IR/DebugInfo.cpp#L1489-L1493
    //
    // Therefore, we don't need to call `LLVMDisposeMessage`. The memory
    // gets freed when calling `LLVMDisposeDIBuilder`. Example:
    // https://github.com/llvm/llvm-project/blob/eee1f7cef856241ad7d66b715c584d29b1c89ca9/llvm/tools/llvm-c-test/debuginfo.c#L249-L255
    let ptr = unsafe { LLVMDITypeGetName(metadata_ref, &mut len) };
    (!ptr.is_null()).then(|| unsafe { slice::from_raw_parts(ptr.cast(), len) })
}

/// Represents an LLVM debug info type.
pub(crate) struct DIType<'ctx> {
    metadata_ref: LLVMMetadataRef,
    _marker: PhantomData<&'ctx ()>,
}

impl DIType<'_> {
    /// # Safety
    ///
    /// `metadata_ref` must refer to a live [LLVM `DIType`](https://llvm.org/doxygen/classllvm_1_1DIType.html)
    /// for the lifetime of this wrapper.
    pub(super) unsafe fn from_metadata_ref(metadata_ref: LLVMMetadataRef) -> Self {
        Self {
            metadata_ref,
            _marker: PhantomData,
        }
    }

    /// Returns the offset of the type in bits. This offset is used in case the
    /// type is a member of a composite type.
    fn offset_in_bits(&self) -> u64 {
        unsafe { LLVMDITypeGetOffsetInBits(self.metadata_ref) }
    }
}

/// Represents the operands for a [`DICompositeType`]. The enum values
/// correspond to the operand indices within metadata nodes.
#[repr(u32)]
enum DICompositeTypeOperand {
    /// Elements of the composite type. Reference in [LLVM 21][llvm-21].
    ///
    /// [llvm-21]: https://github.com/llvm/llvm-project/blob/llvmorg-21.1.0-rc3/llvm/include/llvm/IR/DebugInfoMetadata.h#L1813
    Elements = 6,
}

/// Represents the debug info for a composite type in LLVM IR.
///
/// Composite type is a kind of type that can include other types, such as
/// structures, enums, unions, etc.
pub(crate) struct DICompositeType<'ctx> {
    di_type: DIType<'ctx>,
    value_ref: LLVMValueRef,
}

impl<'ctx> From<DICompositeType<'ctx>> for DIType<'ctx> {
    fn from(composite: DICompositeType<'ctx>) -> Self {
        let DICompositeType {
            di_type,
            value_ref: _,
        } = composite;
        di_type
    }
}

impl DICompositeType<'_> {
    /// # Safety
    ///
    /// Both handles must refer to the same live [LLVM `DICompositeType`](https://llvm.org/doxygen/classllvm_1_1DICompositeType.html)
    /// for the lifetime of this wrapper.
    pub(super) unsafe fn from_refs(value_ref: LLVMValueRef, metadata_ref: LLVMMetadataRef) -> Self {
        Self {
            di_type: unsafe { DIType::from_metadata_ref(metadata_ref) },
            value_ref,
        }
    }

    /// Returns an iterator over elements (struct fields, enum variants, etc.)
    /// of the composite type.
    fn elements(&self) -> impl Iterator<Item = Metadata<'_>> {
        let elements =
            unsafe { LLVMGetOperand(self.value_ref, DICompositeTypeOperand::Elements as u32) };
        let operands = if elements.is_null() {
            0
        } else {
            unsafe { LLVMGetNumOperands(elements) }
        };

        (0..operands).map(move |i| unsafe {
            Metadata::from_value_ref(LLVMGetOperand(elements, i.cast_unsigned()))
        })
    }

    /// Returns the name of the composite type.
    pub(crate) fn name(&self) -> Option<&[u8]> {
        unsafe { di_type_name(self.di_type.metadata_ref) }
    }

    /// Returns the flags associated with the composite type.
    pub(crate) fn flags(&self) -> LLVMDIFlags {
        unsafe { LLVMDITypeGetFlags(self.di_type.metadata_ref) }
    }

    /// Sorts the type members by their bit offsets for BTF emission.
    pub(crate) fn sort_members(&mut self, context: &LLVMContext) {
        let mut members: Vec<DIType<'_>> = self
            .elements()
            .filter_map(|element| match element {
                Metadata::DICompositeType(composite) => Some(composite.into()),
                Metadata::DIDerivedType(member) => Some(member),
                Metadata::DISubprogram(_) => None,
                Metadata::Other(_) => None,
            })
            .collect();
        if members.is_empty() {
            return;
        }
        members.sort_by_cached_key(DIType::offset_in_bits);
        let mut elements: Vec<_> = members
            .into_iter()
            .map(|member| member.metadata_ref)
            .collect();
        unsafe {
            let tuple =
                LLVMMDNodeInContext2(context.as_mut_ptr(), elements.as_mut_ptr(), elements.len());
            LLVMReplaceMDNodeOperandWith(
                self.value_ref,
                DICompositeTypeOperand::Elements as u32,
                tuple,
            )
        }
    }

    /// Replaces the name of the type with a new name.
    ///
    /// # Errors
    ///
    /// Returns a `NulError` if the new name contains a NUL byte, as it cannot
    /// be converted into a `CString`.
    pub(crate) fn replace_name(&mut self, context: &LLVMContext, name: &[u8]) {
        super::ir::replace_name(
            self.value_ref,
            context.as_mut_ptr(),
            DITypeOperand::Name as u32,
            name,
        )
    }

    /// Returns a DWARF tag of the given composite type.
    pub(crate) fn tag(&self) -> DwTag {
        unsafe { di_node_tag(self.di_type.metadata_ref) }
    }
}

/// Represents the operands for a [`DISubprogram`]. The enum values correspond
/// to the operand indices within metadata nodes.
#[repr(u32)]
enum DISubprogramOperand {
    File = 0,
    Scope = 1,
    Name = 2,
    LinkageName = 3,
    Ty = 4,
    Unit = 5,
    RetainedNodes = 7,
}

/// Represents the debug information for a subprogram (function) in LLVM IR.
pub(crate) struct DISubprogram<'ctx> {
    pub value_ref: LLVMValueRef,
    _marker: PhantomData<&'ctx ()>,
}

impl DISubprogram<'_> {
    /// Constructs a new [`DISubprogram`] from the given `value`.
    ///
    /// # Safety
    ///
    /// This method assumes that the provided `value` corresponds to a valid
    /// instance of [LLVM `DISubprogram`](https://llvm.org/doxygen/classllvm_1_1DISubprogram.html).
    /// It's the caller's responsibility to ensure this invariant, as this
    /// method doesn't perform any validation checks.
    pub(crate) unsafe fn from_value_ref(value_ref: LLVMValueRef) -> Self {
        DISubprogram {
            value_ref,
            _marker: PhantomData,
        }
    }

    /// Returns the name of the subprogram.
    pub(crate) fn name(&self) -> Option<&[u8]> {
        let operand = unsafe { LLVMGetOperand(self.value_ref, DISubprogramOperand::Name as u32) };
        mdstring(operand)
    }

    /// Returns the linkage name of the subprogram.
    pub(crate) fn linkage_name(&self) -> Option<&[u8]> {
        let operand =
            unsafe { LLVMGetOperand(self.value_ref, DISubprogramOperand::LinkageName as u32) };
        mdstring(operand)
    }

    fn operand(&self, index: DISubprogramOperand) -> Option<LLVMMetadataRef> {
        let value = unsafe { LLVMGetOperand(self.value_ref, index as u32) };
        (!value.is_null()).then(|| unsafe { LLVMValueAsMetadata(value) })
    }

    fn typed_operand(
        &self,
        index: DISubprogramOperand,
        kind: LLVMMetadataKind,
        error: &'static str,
    ) -> Result<Option<LLVMMetadataRef>, &'static str> {
        let value = self.operand(index);
        if value.is_some_and(|value| {
            discriminant(&unsafe { LLVMGetMetadataKind(value) }) != discriminant(&kind)
        }) {
            return Err(error);
        }
        Ok(value)
    }

    pub(crate) fn ty(&self) -> Result<LLVMMetadataRef, &'static str> {
        self.typed_operand(
            DISubprogramOperand::Ty,
            LLVMMetadataKind::LLVMDISubroutineTypeMetadataKind,
            "function debug information type is not a subroutine type",
        )?
        .ok_or("function debug information has no type")
    }

    pub(crate) fn file(&self) -> Result<LLVMMetadataRef, &'static str> {
        self.typed_operand(
            DISubprogramOperand::File,
            LLVMMetadataKind::LLVMDIFileMetadataKind,
            "function debug information file is not a DIFile",
        )
        .map(|file| file.unwrap_or(ptr::null_mut()))
    }

    pub(crate) fn line(&self) -> u32 {
        unsafe { LLVMDISubprogramGetLine(LLVMValueAsMetadata(self.value_ref)) }
    }

    /// Replaces the name of the subprogram with a new name.
    ///
    /// # Errors
    ///
    /// Returns a `NulError` if the new name contains a NUL byte, as it cannot
    /// be converted into a `CString`.
    pub(crate) fn replace_name(&mut self, context: &LLVMContext, name: &[u8]) {
        super::ir::replace_name(
            self.value_ref,
            context.as_mut_ptr(),
            DISubprogramOperand::Name as u32,
            name,
        )
    }

    pub(crate) fn scope(&self) -> Result<LLVMMetadataRef, &'static str> {
        let scope = self
            .operand(DISubprogramOperand::Scope)
            .ok_or("function debug information has no scope")?;
        // These are the metadata kinds accepted by LLVM's DIScope::classof.
        let is_scope = matches!(
            unsafe { LLVMGetMetadataKind(scope) },
            LLVMMetadataKind::LLVMDIBasicTypeMetadataKind
                | LLVMMetadataKind::LLVMDIFixedPointTypeMetadataKind
                | LLVMMetadataKind::LLVMDIStringTypeMetadataKind
                | LLVMMetadataKind::LLVMDISubrangeTypeMetadataKind
                | LLVMMetadataKind::LLVMDIDerivedTypeMetadataKind
                | LLVMMetadataKind::LLVMDICompositeTypeMetadataKind
                | LLVMMetadataKind::LLVMDISubroutineTypeMetadataKind
                | LLVMMetadataKind::LLVMDIFileMetadataKind
                | LLVMMetadataKind::LLVMDICompileUnitMetadataKind
                | LLVMMetadataKind::LLVMDISubprogramMetadataKind
                | LLVMMetadataKind::LLVMDILexicalBlockMetadataKind
                | LLVMMetadataKind::LLVMDILexicalBlockFileMetadataKind
                | LLVMMetadataKind::LLVMDINamespaceMetadataKind
                | LLVMMetadataKind::LLVMDICommonBlockMetadataKind
                | LLVMMetadataKind::LLVMDIModuleMetadataKind
        );
        if !is_scope {
            return Err("function debug information scope is not a DIScope");
        }
        Ok(scope)
    }

    pub(crate) fn unit(&self) -> Result<Option<LLVMMetadataRef>, &'static str> {
        self.typed_operand(
            DISubprogramOperand::Unit,
            LLVMMetadataKind::LLVMDICompileUnitMetadataKind,
            "function debug information unit is not a compile unit",
        )
    }

    pub(crate) fn set_unit(&mut self, unit: LLVMMetadataRef) {
        unsafe {
            LLVMReplaceMDNodeOperandWith(self.value_ref, DISubprogramOperand::Unit as u32, unit)
        };
    }

    pub(crate) fn retained_nodes(&self) -> Result<Option<LLVMMetadataRef>, &'static str> {
        self.typed_operand(
            DISubprogramOperand::RetainedNodes,
            LLVMMetadataKind::LLVMMDTupleMetadataKind,
            "function debug information retained nodes are not a tuple",
        )
    }

    pub(crate) fn set_retained_nodes(&mut self, nodes: LLVMMetadataRef) {
        unsafe {
            LLVMReplaceMDNodeOperandWith(
                self.value_ref,
                DISubprogramOperand::RetainedNodes as u32,
                nodes,
            )
        };
    }
}
