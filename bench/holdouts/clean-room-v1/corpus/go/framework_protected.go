package holdout

import "crypto/tls"

func GoFrameworkProtected() {
	_ = &tls.Config{InsecureSkipVerify: false}
}
