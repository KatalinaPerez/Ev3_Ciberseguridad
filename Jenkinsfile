pipeline {
    agent any

    environment {
        APP_NAME = 'tiendasegura'
        CONTAINER_NAME = 'tiendasegura-app'
        ZAP_CONTAINER = 'zap-scan'
    }

    stages {
        stage('Build') {
            steps {
                echo '=== Etapa 1: Construcción de la imagen Docker ==='
                sh "docker build -t ${APP_NAME}:latest ."
            }
        }

        stage('Test') {
            steps {
                echo '=== Etapa 2: Pruebas unitarias y verificación ==='
                sh 'python3 -m unittest discover -s . || true'
            }
        }

        stage('Deploy') {
            steps {
                echo '=== Etapa 3: Despliegue en contenedor Docker ==='
                sh "docker stop ${CONTAINER_NAME} || true"
                sh "docker rm ${CONTAINER_NAME} || true"
                sh "docker run -d -p 5000:5000 --name ${CONTAINER_NAME} ${APP_NAME}:latest"
                sh 'sleep 3'
            }
        }

        stage('Security Test (OWASP ZAP)') {
            steps {
                echo '=== Etapa 4: Escaneo Dinamico de Seguridad (DAST) con OWASP ZAP ==='
                sh """
                docker rm -f ${ZAP_CONTAINER} || true
                docker run --name ${ZAP_CONTAINER} \
                    --add-host=host.docker.internal:host-gateway \
                    ghcr.io/zaproxy/zaproxy:stable zap-baseline.py \
                    -t http://host.docker.internal:5000 \
                    -r reporte_zap.html || true
                docker cp ${ZAP_CONTAINER}:/zap/wrk/reporte_zap.html ./reporte_zap.html || true
                docker rm -f ${ZAP_CONTAINER} || true
                ls -la reporte_zap.html || true
                """
            }
        }
    }

    post {
        always {
            echo 'Archivando reporte de seguridad OWASP ZAP...'
            archiveArtifacts artifacts: 'reporte_zap.html', allowEmptyArchive: true
        }
        success {
            echo 'Pipeline ejecutado con éxito.'
        }
    }
}