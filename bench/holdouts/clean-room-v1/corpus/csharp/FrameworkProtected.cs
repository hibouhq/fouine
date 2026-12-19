class FrameworkProtected {
    object Configure(object policy) {
        policy.WithOrigins("https://app.example.invalid");
        return Html.Raw("<p>static</p>");
    }
}
