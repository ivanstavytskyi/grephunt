// CI: test -> build image -> push to the local registry -> new image tag in deploy/.
// Argo CD sees the commit in GitLab and rolls the new image out to k3s.
pipeline {
  agent any

  options {
    disableConcurrentBuilds()
    timestamps()
  }

  triggers {
    // Check GitLab for new commits every 2 minutes (no webhook needed).
    pollSCM('H/2 * * * *')
  }

  environment {
    IMAGE       = 'localhost:5000/grephunt'
    // Change to your GitLab project address (the one from Code -> Clone with HTTPS, without https://).
    GITLAB_REPO = 'gitlab.example.com/grephunt/grephunt.git'
  }

  stages {
    stage('Skip deploy commits') {
      steps {
        script {
          def message = sh(script: 'git log -1 --pretty=%B', returnStdout: true).trim()
          env.SKIP = message.contains('[skip ci]') ? 'true' : 'false'
          env.TAG = sh(script: 'git rev-parse --short=8 HEAD', returnStdout: true).trim()
          if (env.SKIP == 'true') {
            currentBuild.description = 'deploy commit, skipped'
          }
        }
      }
    }

    stage('Test') {
      when { environment name: 'SKIP', value: 'false' }
      steps {
        sh 'docker build --target test -t grephunt-test:${TAG} .'
      }
    }

    stage('Build') {
      when { environment name: 'SKIP', value: 'false' }
      steps {
        sh 'docker build --target runtime -t ${IMAGE}:${TAG} .'
      }
    }

    stage('Push') {
      when { environment name: 'SKIP', value: 'false' }
      steps {
        sh 'docker push ${IMAGE}:${TAG}'
      }
    }

    stage('Update deploy/') {
      when { environment name: 'SKIP', value: 'false' }
      steps {
        withCredentials([usernamePassword(credentialsId: 'gitlab-push', usernameVariable: 'GL_USER', passwordVariable: 'GL_TOKEN')]) {
          sh '''
            sed -i "s/^\\(\\s*newTag:\\).*/\\1 \\"${TAG}\\"/" deploy/kustomization.yaml
            git config user.name  "Jenkins"
            git config user.email "jenkins@localhost"
            git add deploy/kustomization.yaml
            git commit -m "chore(deploy): grephunt ${TAG} [skip ci]"
            git push "https://${GL_USER}:${GL_TOKEN}@${GITLAB_REPO}" HEAD:main
          '''
        }
      }
    }
  }

  post {
    always {
      sh 'docker image rm grephunt-test:${TAG} || true'
    }
  }
}
