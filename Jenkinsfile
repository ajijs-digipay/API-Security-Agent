pipeline {
  agent any

  parameters {
    string(name: 'DIGIPAY_AGENT_URL', defaultValue: 'http://127.0.0.1:8082', description: 'DigiPay API Security Agent Backend URL')
    string(name: 'ENVIRONMENT_ID', defaultValue: '1', description: 'Authorized QA/UAT Environment ID')
    string(name: 'MODULE_FILTER', defaultValue: 'MOD-01', description: 'Optional module filter (blank for all)')
    choice(name: 'SCAN_MODE', choices: ['active', 'passive'], description: 'Scan execution mode')
    string(name: 'RELEASE_VERSION', defaultValue: 'v1.0.0', description: 'Release tag')
  }

  triggers {
    cron('H 2 * * 1-5')
  }

  stages {
    stage('Run DigiPay API Security Scan') {
      steps {
        sh """
          python scripts/jenkins_scan.py \
            --api-url ${params.DIGIPAY_AGENT_URL} \
            --env-id ${params.ENVIRONMENT_ID} \
            --module "${params.MODULE_FILTER}" \
            --mode ${params.SCAN_MODE} \
            --release "${params.RELEASE_VERSION}" \
            --report-dir reports
        """
      }
    }
  }

  post {
    always {
      archiveArtifacts artifacts: 'reports/*', allowEmptyArchive: true
    }
  }
}
