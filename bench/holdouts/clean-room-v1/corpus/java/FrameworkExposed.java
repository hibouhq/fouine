class FrameworkExposed {
    void configure(WebSecurityCustomizer web, SslContextBuilder netty) {
        web.ignoring().requestMatchers("/**");
        netty.trustManager(InsecureTrustManagerFactory.INSTANCE);
    }
}
