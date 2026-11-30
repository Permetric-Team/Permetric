terraform {
  required_version = ">= 1.6.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.60"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.6"
    }
  }
}

provider "aws" {
  region  = var.region
  profile = var.aws_profile

  default_tags {
    tags = {
      Project     = "permetric"
      ManagedBy   = "terraform"
      Environment = var.environment
    }
  }
}

# CloudFront 인증서는 반드시 us-east-1 에 있어야 한다(AWS 제약).
provider "aws" {
  alias   = "us_east_1"
  region  = "us-east-1"
  profile = var.aws_profile

  default_tags {
    tags = {
      Project     = "permetric"
      ManagedBy   = "terraform"
      Environment = var.environment
    }
  }
}
