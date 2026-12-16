/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/*
 * An error loading the configured CRL(s) must prevent the connector from starting rather than being logged and
 * ignored. If the error is ignored, the connector starts without the CRL(s) and the OpenSSL verify callback treats the
 * resulting X509_V_ERR_UNABLE_TO_GET_CRL as success, so revoked client certificates are accepted.
 */
@RunWith(Parameterized.class)
public class TestCrlSupportLoadFailure extends TomcatBaseTest {

    @Parameters(name = "{0} with OpenSSL trust {2}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE, Boolean.TRUE,
                "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation" });
        parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE, Boolean.FALSE,
                "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation" });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS,
                TesterSupport.CLIENT_CRL_JKS);
    }


    @Test
    public void testValidCrlFile() throws Exception {
        getSslHostConfig().setCertificateRevocationListFile(new File(TesterSupport.EMPTY_CRL).getAbsolutePath());
        TesterSupport.configureClientSsl(false, TesterSupport.CLIENT_JKS);

        getTomcatInstance().start();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/protected");
        Assert.assertEquals("OK-" + TesterSupport.ROLE, res.toString());
    }


    @Test
    public void testInvalidCrlFile() throws Exception {
        // The file exists (so the configuration is accepted) but it does not contain a PEM encoded CRL
        getSslHostConfig().setCertificateRevocationListFile(
                new File(TesterSupport.LOCALHOST_CRL_RSA_JKS).getAbsolutePath());

        doTestStartFails();
    }


    @Test
    public void testInvalidCrlPath() throws Exception {
        // An empty directory name is rejected by OpenSSL
        getSslHostConfig().setCertificateRevocationListPath("");

        doTestStartFails();
    }


    private void doTestStartFails() {
        try {
            getTomcatInstance().start();
            Assert.fail("Connector started even though the configured CRL could not be loaded");
        } catch (LifecycleException expected) {
            // Expected
        }
    }


    private SSLHostConfig getSslHostConfig() {
        return getTomcatInstance().getConnector().findSslHostConfigs()[0];
    }
}
