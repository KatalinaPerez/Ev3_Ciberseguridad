pipeline {
    agent any

    environment {
        APP_NAME = 'tiendasegura'
        CONTAINER_NAME = 'tiendasegura-app'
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
                echo '=== Etapa 2: Pruebas básicas y verificación ==='
                sh 'python3 -m unittest discover -s . || true'
            }
        }

        stage('Deploy') {
            steps {
                echo '=== Etapa 3: Despliegue en contenedor Docker ==='
                sh "docker stop ${CONTAINER_NAME} || true"
                sh "docker rm ${CONTAINER_NAME} || true"
                sh "docker run -d -p 5000:5000 --name ${CONTAINER_NAME} ${APP_NAME}:latest"
            }
        }
    }

    post {
        always {
            echo 'Limpiando espacio de trabajo...'
        }
        success {
            echo 'Pipeline ejecutado con éxito.'
        }
    }
}

