pub fn archive_jwt_protected(base: &Path, validation: &mut Validation) {
    let _out = base.join("fixed.txt");
    validation.validate_exp = true;
}
