import {
  ConflictException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { AuthDto } from './dto';
import argon from 'argon2';
import { PrismaService } from 'src/prisma/prisma.service';

import { PrismaClientKnownRequestError } from '@prisma/client/runtime/library';
import { JwtService } from '@nestjs/jwt';
import { ConfigService } from '@nestjs/config';

@Injectable({})
export class AuthService {
  constructor(
    private prisma: PrismaService,
    private jwt: JwtService,
    private config: ConfigService,
  ) {}
  async signUp(dto: AuthDto) {
    try {
      const hash = await argon.hash(dto.password);
      const user = await this.prisma.user.create({
        data: {
          email: dto.email,
          password: hash,
        },
      });
      const { password, ...safeUser } = user;
      return { safeUser };
    } catch (error) {
      if (error instanceof PrismaClientKnownRequestError) {
        if (error.code === 'P2002') {
          throw new ConflictException('Email is taken');
        }
      }
      throw new Error();
    }
  }
  async signIn(dto: AuthDto) {
    try {
      const user = await this.prisma.user.findUnique({
        where: {
          email: dto.email,
        },
      });
      if (!user) {
        throw new NotFoundException('User Does not Exist');
      }
      const isMatch = await argon.verify(user.password, dto.password);
      if (!isMatch) {
        throw new UnauthorizedException('Invalid Credidentail');
      }
      return this.signToken(user.id, user.email);
    } catch (error) {
      return error;
    }
  }
  signToken(userId: number, email: string): { token: string } {
    const payload = {
      sub: userId,
      email,
    };
    return {
      token: this.jwt.sign(payload, {
        expiresIn: '1h',
        secret: this.config.get('JWT_SECRET'),
      }),
    };
  }
}
